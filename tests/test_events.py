from __future__ import annotations

import time

import pytest

from tiviss_client.events import SecurityEventQueue, redact
from tiviss_client.transport import TransportError


class OkTransport:
    def __init__(self):
        self.calls = []

    def request(self, method, path, *, payload=None, idempotency_key=None, **_kw):
        self.calls.append((method, path, payload, idempotency_key))
        return {"accepted": [event["event_id"] for event in payload["events"]]}


class DownTransport:
    def request(self, *_args, **_kwargs):
        raise TransportError("offline")


def test_enqueue_and_flush(tmp_path):
    queue = SecurityEventQueue(tmp_path / "events.db", device_id="dev-1")
    first = queue.enqueue("policy.missing", "warning", {"action": "file.read"})
    second = queue.enqueue("transfer.rejected", "error", {"reason": "hash"})
    assert queue.count() == 2

    transport = OkTransport()
    result = queue.flush(transport)
    assert result.accepted == 2
    assert result.failed == 0
    assert queue.count() == 0
    payload = transport.calls[0][2]
    assert payload["schema_version"] == 1
    assert payload["device_id"] == "dev-1"
    assert {event["event_id"] for event in payload["events"]} == {first, second}


def test_transport_failure_keeps_events_and_schedules_backoff(tmp_path):
    queue = SecurityEventQueue(tmp_path / "events.db", backoff_base=10.0, jitter=lambda: 0.0)
    queue.enqueue("policy.missing", "warning")
    before = time.time()
    result = queue.flush(DownTransport())
    assert result.failed == 1
    assert queue.count() == 1
    # Not eligible again immediately: the retry is deferred with jittered
    # exponential backoff instead of hammering a failing server.
    assert queue.pending() == []
    next_at = queue.next_attempt_at()
    assert next_at is not None and next_at >= before + 10.0


def test_queue_is_bounded_and_reports_drops(tmp_path):
    queue = SecurityEventQueue(tmp_path / "events.db", max_events=3)
    for index in range(5):
        queue.enqueue(f"event.{index}", "info", {"index": index})
    assert queue.count() == 3
    assert queue.dropped_count() == 2
    kinds = [event.kind for event in queue.pending()]
    assert kinds == ["event.2", "event.3", "event.4"]

    transport = OkTransport()
    result = queue.flush(transport)
    assert result.dropped_reported == 2
    assert queue.dropped_count() == 0


def test_poison_events_are_dead_lettered(tmp_path):
    class Rejecting:
        def request(self, *_args, **_kwargs):
            return {"accepted": [], "rejected": [{"id": event_id, "reason": "invalid"}]}

    queue = SecurityEventQueue(tmp_path / "events.db")
    event_id = queue.enqueue("bad", "info")
    result = queue.flush(type("T", (), {"request": staticmethod(Rejecting().request)})())
    assert result.accepted == 0
    assert result.failed == 0
    assert queue.count() == 0
    assert queue.dead_letters()[0]["event_id"] == event_id


def test_batch_ack_without_ids_does_not_resend(tmp_path):
    class BatchAck:
        def request(self, *_args, **_kwargs):
            return {"ok": True}

    queue = SecurityEventQueue(tmp_path / "events.db")
    queue.enqueue("one", "info")
    queue.enqueue("two", "info")
    result = queue.flush(BatchAck())
    assert result.accepted == 2
    assert queue.count() == 0


def test_events_are_durable_across_reopen(tmp_path):
    path = tmp_path / "events.db"
    with SecurityEventQueue(path) as queue:
        queue.enqueue("persisted", "info")
    with SecurityEventQueue(path) as reopened:
        assert reopened.count() == 1


def test_details_are_redacted():
    redacted = redact(
        {
            "credential": "device.secret",
            "nested": {"api_token": "abc", "ok": "value"},
            "long": "x" * 2000,
        }
    )
    assert redacted["credential"] == "[redacted]"
    assert redacted["nested"]["api_token"] == "[redacted]"
    assert redacted["nested"]["ok"] == "value"
    assert len(redacted["long"]) < 600


def test_stored_details_never_contain_secret(tmp_path):
    queue = SecurityEventQueue(tmp_path / "events.db")
    queue.enqueue("auth.failed", "warning", {"password": "hunter2", "device_id": "d"})
    event = queue.pending()[0]
    assert event.details["password"] == "[redacted]"
    assert "hunter2" not in str(event.details)


def test_invalid_severity_rejected(tmp_path):
    queue = SecurityEventQueue(tmp_path / "events.db")
    with pytest.raises(ValueError):
        queue.enqueue("x", "loud")
