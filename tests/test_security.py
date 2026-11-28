from __future__ import annotations

import hashlib

import pytest

from tiviss_client.config import ClientConfig
from tiviss_client.policy import PolicyBundle, PolicyDenied, PolicyUnavailableError
from tiviss_client.scanner import ScanOutcome, ScanResult
from tiviss_client.security import DeviceSecurityClient
from tiviss_client.transport import TransportError


def _policy(**overrides):
    import time

    now = int(time.time())
    document = {
        "schema_version": 1,
        "policy_version": "v-test",
        "issued_at": now - 1,
        "expires_at": now + 300,
        "allow": ["file.read"],
        "deny": [],
        "rules": [],
        "revoked_capabilities": [],
    }
    document.update(overrides)
    return PolicyBundle.from_dict(document)


class FakeTransport:
    def __init__(self, payload=b"artifact", *, policy=None, corrupt=False):
        self.payload = payload
        self.policy = policy or _policy()
        self.corrupt = corrupt
        self.downloaded = 0

    def request(self, method, path, **_kwargs):
        if path == "/v1/security/policy":
            return self.policy.to_dict()
        if path.startswith("/v1/transfers/") and path.endswith("/content"):
            return {}
        return {
            "artifact_id": "art-1",
            "filename": "thing.bin",
            "size": len(self.payload),
            "sha256": "0" * 64 if self.corrupt else hashlib.sha256(self.payload).hexdigest(),
            "content_type": "application/octet-stream",
            "version": "1",
        }

    def download_to(self, path, destination, **_kwargs):
        self.downloaded += 1
        destination.write_bytes(self.payload)
        return len(self.payload)


class CleanScanner:
    name = "clean-fixture"

    def scan(self, path):
        return ScanResult(outcome=ScanOutcome.CLEAN, scanner=self.name)


class DetectingScanner:
    name = "detect-fixture"

    def scan(self, path):
        return ScanResult(
            outcome=ScanOutcome.DETECTED, scanner=self.name, signature="Test-Signature"
        )


class ErrorScanner:
    name = "error-fixture"

    def scan(self, path):
        return ScanResult(outcome=ScanOutcome.ERROR, scanner=self.name)


def _config(tmp_path):
    return ClientConfig(
        core_url="https://core.example", state_dir=tmp_path / "state", device_id="dev-1"
    )


def test_authorize_fails_closed_when_policy_missing(tmp_path):
    transport = FakeTransport()
    client = DeviceSecurityClient(
        _config(tmp_path), transport=transport, embedded_policy=None
    )
    try:
        with pytest.raises(PolicyUnavailableError):
            client.authorize("file.read", "r")
    finally:
        client.close()


def test_policy_refresh_records_event(tmp_path):
    client = DeviceSecurityClient(_config(tmp_path), transport=FakeTransport())
    try:
        client.refresh_policy()
        kinds = [event.kind for event in client.events.pending()]
        assert "policy.updated" in kinds
    finally:
        client.close()


def test_denied_action_is_recorded(tmp_path):
    policy = _policy(deny=["file.read"])
    client = DeviceSecurityClient(
        _config(tmp_path), transport=FakeTransport(policy=policy)
    )
    try:
        client.refresh_policy()
        with pytest.raises(PolicyDenied):
            client.authorize("file.read", "secret")
        kinds = [event.kind for event in client.events.pending()]
        assert "policy.denied" in kinds
    finally:
        client.close()


def test_clean_artifact_is_accepted(tmp_path):
    client = DeviceSecurityClient(
        _config(tmp_path), transport=FakeTransport(), scanner=CleanScanner()
    )
    try:
        decision = client.fetch_artifact("art-1")
        assert decision.accepted
        assert decision.path.read_bytes() == b"artifact"
        assert decision.scan.outcome is ScanOutcome.CLEAN
    finally:
        client.close()


def test_detected_artifact_is_quarantined(tmp_path):
    client = DeviceSecurityClient(
        _config(tmp_path), transport=FakeTransport(), scanner=DetectingScanner()
    )
    try:
        decision = client.fetch_artifact("art-1")
        assert decision.accepted is False
        assert decision.path is None
        assert decision.quarantine_item is not None
        assert client.quarantine.list_items()[0].scan_outcome == "DETECTED"
    finally:
        client.close()


def test_unscanned_artifact_is_held_by_default(tmp_path):
    client = DeviceSecurityClient(_config(tmp_path), transport=FakeTransport())
    try:
        decision = client.fetch_artifact("art-1")
        assert decision.accepted is False
        assert decision.scan.outcome is ScanOutcome.NOT_SCANNED
    finally:
        client.close()


def test_unscanned_can_be_allowed_explicitly(tmp_path):
    client = DeviceSecurityClient(_config(tmp_path), transport=FakeTransport())
    try:
        decision = client.fetch_artifact("art-1", allow_unscanned=True)
        assert decision.accepted
        assert client.events.pending()[0].kind == "transfer.unscanned_allowed"
    finally:
        client.close()


def test_scanner_error_is_not_clean(tmp_path):
    client = DeviceSecurityClient(
        _config(tmp_path), transport=FakeTransport(), scanner=ErrorScanner()
    )
    try:
        decision = client.fetch_artifact("art-1")
        assert decision.accepted is False
        assert decision.scan.outcome is ScanOutcome.ERROR
    finally:
        client.close()


def test_corrupted_artifact_is_rejected_and_not_downloaded_twice(tmp_path):
    transport = FakeTransport(corrupt=True)
    client = DeviceSecurityClient(_config(tmp_path), transport=transport)
    try:
        with pytest.raises(Exception):
            client.fetch_artifact("art-1")
        assert transport.downloaded == 1
        assert client.events.pending()[0].kind == "transfer.rejected"
    finally:
        client.close()


def test_release_requires_policy_authorization(tmp_path):
    policy = _policy(allow=["quarantine.release"])
    client = DeviceSecurityClient(
        _config(tmp_path),
        transport=FakeTransport(policy=policy),
        scanner=DetectingScanner(),
    )
    try:
        client.refresh_policy()
        decision = client.fetch_artifact("art-1")
        item_id = decision.quarantine_item.item_id
        path = client.release_quarantine(item_id)
        assert path.read_bytes() == b"artifact"
    finally:
        client.close()


def test_requires_credential_without_injected_transport(tmp_path):
    from tiviss_client.security import SecurityClientError

    with pytest.raises(SecurityClientError):
        DeviceSecurityClient(_config(tmp_path))


def test_event_flush_reports_transport_failure(tmp_path):
    class Down:
        def request(self, *_a, **_k):
            raise TransportError("offline")

        def download_to(self, *_a, **_k):
            raise TransportError("offline")

    client = DeviceSecurityClient(_config(tmp_path), transport=Down())
    try:
        client.record("test", "info")
        result = client.flush_events()
        assert result.all_delivered is False
    finally:
        client.close()
