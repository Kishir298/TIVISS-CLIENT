"""Durable health reports use bounded storage and deferred retries."""

from __future__ import annotations

import time

import pytest

from tiviss_client.events import backoff_delay
from tiviss_client.health import HealthReportQueue
from tiviss_client.transport import TransportError


class OkTransport:
    def __init__(self) -> None:
        self.calls = []

    def request(self, method, path, *, payload=None, idempotency_key=None):
        self.calls.append((method, path, payload, idempotency_key))
        return {"ok": True}


class DownTransport:
    def request(self, *args, **kwargs):
        raise TransportError("offline")


def test_enqueue_validates_and_preserves_measured_metrics(tmp_path):
    with HealthReportQueue(tmp_path / "health.db", device_id="dev-1") as queue:
        queue.enqueue("pdp", "ok", {"latency_ms": 4, "cpu_percent": None})
        with pytest.raises(ValueError):
            queue.enqueue("pdp", "unknown")
        report = queue.pending()[0]
        assert report.metrics["latency_ms"] == 4
        assert report.metrics["cpu_percent"] is None


def test_flush_delivers_the_versioned_batch(tmp_path):
    with HealthReportQueue(tmp_path / "health.db", device_id="dev-1") as queue:
        first = queue.enqueue("pdp", "ok", {"latency_ms": 3})
        second = queue.enqueue("scanner", "degraded", {"engine": "unavailable"})
        transport = OkTransport()
        result = queue.flush(transport)
        assert result.sent == 2 and result.accepted == 2 and result.failed == 0
        method, path, payload, key = transport.calls[0]
        assert (method, path) == ("POST", "/v1/health/report")
        assert payload["schema_version"] == 1
        assert payload["device_id"] == "dev-1"
        assert {item["report_id"] for item in payload["reports"]} == {first, second}
        assert key == first
        assert queue.count() == 0


def test_offline_reports_are_deferred_with_backoff(tmp_path):
    with HealthReportQueue(
        tmp_path / "health.db", backoff_base=10.0, jitter=lambda: 0.0
    ) as queue:
        queue.enqueue("pdp", "failed", {"reason": "unreachable"})
        before = time.time()
        result = queue.flush(DownTransport())
        assert result.failed == 1
        assert queue.count() == 1
        assert queue.pending() == []
        assert queue.next_attempt_at() >= before + 10.0


def test_queue_is_bounded_and_reports_drops(tmp_path):
    with HealthReportQueue(tmp_path / "health.db", max_reports=2) as queue:
        for index in range(4):
            queue.enqueue("pdp", "ok", {"sample": index})
        assert queue.count() == 2
        assert queue.dropped_count() == 2
        result = queue.flush(OkTransport())
        assert result.accepted == 2


def test_backoff_is_exponential_capped_and_jittered():
    assert backoff_delay(1, base=10, cap=1000, jitter=lambda: 0.0) == 10
    assert backoff_delay(2, base=10, cap=1000, jitter=lambda: 0.0) == 20
    assert backoff_delay(3, base=10, cap=1000, jitter=lambda: 0.0) == 40
    assert backoff_delay(20, base=10, cap=1000, jitter=lambda: 0.0) == 1000
    assert backoff_delay(1, base=10, cap=1000, jitter=lambda: 0.5) == 15
