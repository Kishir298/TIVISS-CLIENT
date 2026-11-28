from __future__ import annotations

import pytest

from tiviss_client.quarantine import (
    QuarantineError,
    QuarantineStore,
    ReleaseDenied,
)


def _flagged(tmp_path, name="suspicious.bin", data=b"untrusted"):
    source = tmp_path / name
    source.write_bytes(data)
    return source


def test_quarantine_moves_file_and_records_metadata(tmp_path):
    store = QuarantineStore(tmp_path / "q")
    source = _flagged(tmp_path)
    item = store.quarantine(
        source, reason="scanner detected", scan_outcome="DETECTED"
    )
    assert not source.exists()
    assert item.sha256
    assert item.size == len(b"untrusted")
    listed = store.list_items()
    assert listed[0].item_id == item.item_id
    assert listed[0].scan_outcome == "DETECTED"


def test_release_requires_explicit_authorization(tmp_path):
    store = QuarantineStore(tmp_path / "q")
    item = store.quarantine(_flagged(tmp_path), reason="unverified")
    with pytest.raises(ReleaseDenied):
        store.release(item.item_id, authorize=lambda _i: False, destination_dir=tmp_path / "out")
    assert (tmp_path / "q" / item.item_id / "payload.bin").is_file()


def test_release_denies_when_authorization_raises(tmp_path):
    store = QuarantineStore(tmp_path / "q")
    item = store.quarantine(_flagged(tmp_path), reason="unverified")

    def broken(_item):
        raise RuntimeError("policy unavailable")

    with pytest.raises(ReleaseDenied):
        store.release(item.item_id, authorize=broken, destination_dir=tmp_path / "out")


def test_authorized_release_moves_file_out(tmp_path):
    store = QuarantineStore(tmp_path / "q")
    item = store.quarantine(_flagged(tmp_path), reason="false positive")
    seen = {}

    def authorize(candidate):
        seen["item"] = candidate
        return True

    target = store.release(
        item.item_id, authorize=authorize, destination_dir=tmp_path / "out"
    )
    assert seen["item"].item_id == item.item_id
    assert target.read_bytes() == b"untrusted"
    assert store.list_items()[0].released_at is not None
    with pytest.raises(QuarantineError):
        store.release(item.item_id, authorize=lambda _i: True, destination_dir=tmp_path / "out")


def test_double_release_and_missing_item(tmp_path):
    store = QuarantineStore(tmp_path / "q")
    with pytest.raises(QuarantineError):
        store.get("deadbeef")
    with pytest.raises(QuarantineError):
        store.quarantine(tmp_path / "missing.bin", reason="x")


def test_purge_removes_item(tmp_path):
    store = QuarantineStore(tmp_path / "q")
    item = store.quarantine(_flagged(tmp_path), reason="x")
    store.purge(item.item_id)
    assert store.list_items() == []
