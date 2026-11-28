from __future__ import annotations

import time

import pytest

from tiviss_client.policy import (
    PolicyBundle,
    PolicyDenied,
    PolicyError,
    PolicyService,
    PolicyStore,
    PolicyUnavailableError,
)
from tiviss_client.transport import TransportError


def _document(**overrides):
    now = int(time.time())
    document = {
        "schema_version": 1,
        "policy_version": "v1",
        "issued_at": now - 10,
        "expires_at": now + 300,
        "allow": ["file.read", "memory.*"],
        "deny": ["memory.write"],
        "rules": [],
        "revoked_capabilities": [{"jti": "cap-1", "reason": "rotated"}],
    }
    document.update(overrides)
    return document


class FakeTransport:
    def __init__(self, document=None, error=None):
        self.document = document
        self.error = error
        self.calls = []

    def request(self, method, path, **_kwargs):
        self.calls.append((method, path))
        if self.error:
            raise self.error
        return self.document


def test_parse_and_deny_wins():
    bundle = PolicyBundle.from_dict(
        _document(
            rules=[
                {"effect": "allow", "action": "memory.*"},
                {"effect": "deny", "action": "memory.write"},
            ]
        )
    )
    assert bundle.decide(subject="dev", action="memory.read", resource="x")[0] is True
    assert bundle.decide(subject="dev", action="memory.write", resource="x")[0] is False
    assert bundle.decide(subject="dev", action="net.connect", resource="x")[0] is False


def test_wildcard_action_patterns():
    bundle = PolicyBundle.from_dict(_document(allow=["*"]))
    assert bundle.decide(subject="s", action="anything.at.all", resource="r")[0]


def test_rejects_unknown_schema_and_bad_shapes():
    with pytest.raises(PolicyError):
        PolicyBundle.from_dict(_document(schema_version=2))
    with pytest.raises(PolicyError):
        PolicyBundle.from_dict(_document(allow="not-a-list"))
    with pytest.raises(PolicyError):
        PolicyBundle.from_dict(_document(expires_at=0))


def test_revocation_lookup():
    bundle = PolicyBundle.from_dict(_document())
    assert bundle.is_revoked("cap-1")
    assert not bundle.is_revoked("cap-2")
    assert bundle.revoked_ids() == frozenset({"cap-1"})


def test_store_roundtrip_and_corruption(tmp_path):
    store = PolicyStore(tmp_path / "policy.json")
    bundle = PolicyBundle.from_dict(_document())
    store.save(bundle)
    loaded = store.load()
    assert loaded is not None
    assert loaded.policy_version == "v1"
    assert loaded.revoked_ids() == frozenset({"cap-1"})

    store.path.write_text("{not json", encoding="utf-8")
    assert store.load() is None


def test_service_refresh_persists(tmp_path):
    store = PolicyStore(tmp_path / "policy.json")
    transport = FakeTransport(_document())
    service = PolicyService(transport, store)
    bundle = service.refresh()
    assert bundle.policy_version == "v1"
    assert transport.calls == [("GET", "/v1/security/policy")]
    assert store.load() is not None


def test_service_refresh_failure_raises_and_keeps_cache(tmp_path):
    store = PolicyStore(tmp_path / "policy.json")
    store.save(PolicyBundle.from_dict(_document()))
    service = PolicyService(
        FakeTransport(error=TransportError("offline")), store
    )
    with pytest.raises(PolicyUnavailableError):
        service.refresh()
    assert service.current().policy_version == "v1"


def test_expired_cache_fails_closed(tmp_path):
    store = PolicyStore(tmp_path / "policy.json")
    now = int(time.time())
    expired = PolicyBundle.from_dict(
        _document(issued_at=now - 100, expires_at=now - 1)
    )
    store.save(expired)
    service = PolicyService(FakeTransport(), store)
    with pytest.raises(PolicyUnavailableError):
        service.current()
    with pytest.raises(PolicyUnavailableError):
        service.authorize(subject="d", action="file.read", resource="r")


def test_authorize_raises_on_deny(tmp_path):
    store = PolicyStore(tmp_path / "policy.json")
    store.save(PolicyBundle.from_dict(_document()))
    service = PolicyService(FakeTransport(), store)
    assert service.authorize(subject="d", action="file.read", resource="r")
    with pytest.raises(PolicyDenied):
        service.authorize(subject="d", action="memory.write", resource="r")
    assert (
        service.authorize(
            subject="d", action="memory.write", resource="r", raise_on_deny=False
        )
        is False
    )


def test_embedded_policy_is_explicit_and_expiring(tmp_path):
    store = PolicyStore(tmp_path / "policy.json")
    embedded = PolicyBundle.from_dict(_document())
    service = PolicyService(None, store, embedded=embedded)
    assert service.authorize(subject="d", action="file.read", resource="r")

    now = int(time.time())
    expired = PolicyBundle.from_dict(_document(issued_at=now - 100, expires_at=now - 1))
    expired_service = PolicyService(None, store, embedded=expired)
    with pytest.raises(PolicyUnavailableError):
        expired_service.current()


def test_no_policy_source_fails_closed(tmp_path):
    service = PolicyService(None, PolicyStore(tmp_path / "p.json"))
    with pytest.raises(PolicyUnavailableError):
        service.current()
    with pytest.raises(PolicyUnavailableError):
        service.refresh()
