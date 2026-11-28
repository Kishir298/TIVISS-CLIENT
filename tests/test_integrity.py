from __future__ import annotations

import hashlib

import pytest

from tiviss_client.integrity import (
    ArtifactMetadata,
    IntegrityError,
    TransferClient,
    TransferError,
    safe_filename,
    verify_file,
)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FakeTransport:
    def __init__(self, payload: bytes, *, size=None, sha=None, filename="report.bin"):
        self.payload = payload
        self.meta = {
            "artifact_id": "art-1",
            "filename": filename,
            "size": len(payload) if size is None else size,
            "sha256": _sha(payload) if sha is None else sha,
            "content_type": "application/octet-stream",
            "version": "1",
        }
        self.writes = 0

    def request(self, method, path, **_kwargs):
        assert method == "GET"
        return dict(self.meta)

    def download_to(self, path, destination, *, expected_size=None, **_kw):
        self.writes += 1
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(self.payload)
        return len(self.payload)


def test_verified_download_moves_into_downloads(tmp_path):
    payload = b"trusted bytes" * 100
    client = TransferClient(
        FakeTransport(payload), tmp_path / "staging", tmp_path / "downloads"
    )
    path = client.download("art-1")
    assert path.read_bytes() == payload
    assert path.parent == tmp_path / "downloads"
    assert list((tmp_path / "staging").glob("*.part")) == []


def test_hash_mismatch_rejects_and_removes_partial(tmp_path):
    payload = b"corrupted"
    client = TransferClient(
        FakeTransport(payload, sha="0" * 64), tmp_path / "staging", tmp_path / "dl"
    )
    with pytest.raises(IntegrityError):
        client.download("art-1")
    assert list((tmp_path / "staging").glob("*.part")) == []
    assert not (tmp_path / "dl" / "report.bin").exists()


def test_size_mismatch_rejects(tmp_path):
    payload = b"short"
    client = TransferClient(
        FakeTransport(payload, size=999), tmp_path / "staging", tmp_path / "dl"
    )
    with pytest.raises(IntegrityError):
        client.download("art-1")


def test_metadata_rejects_bad_shape(tmp_path):
    transport = FakeTransport(b"x")
    transport.meta["sha256"] = "not-a-hash"
    client = TransferClient(transport, tmp_path / "s", tmp_path / "d")
    with pytest.raises(TransferError):
        client.download("art-1")


def test_metadata_identity_must_match(tmp_path):
    transport = FakeTransport(b"x")
    client = TransferClient(transport, tmp_path / "s", tmp_path / "d")
    with pytest.raises(TransferError):
        client.metadata("other-artifact")


def test_incomplete_files_are_discoverable_and_discardable(tmp_path):
    staging = tmp_path / "staging"
    staging.mkdir()
    (staging / "a.part").write_bytes(b"partial")
    (staging / "b.part").write_bytes(b"partial")
    client = TransferClient(FakeTransport(b"x"), staging, tmp_path / "d")
    assert len(list(client.incomplete_files())) == 2
    assert client.discard_incomplete() == 2
    assert list(client.incomplete_files()) == []


def test_filename_sanitisation_blocks_traversal():
    assert safe_filename("../../etc/passwd") == "passwd"
    assert safe_filename(r"..\..\windows\system32\evil.exe") == "evil.exe"
    assert safe_filename("") == "artifact.bin"


def test_duplicate_download_gets_unique_name(tmp_path):
    payload = b"same"
    client = TransferClient(
        FakeTransport(payload), tmp_path / "s", tmp_path / "d"
    )
    first = client.download("art-1")
    second = client.download("art-1")
    assert first != second
    assert both_verified(first, second, payload)


def both_verified(*paths):
    payload = paths[-1]
    return all(path.read_bytes() == payload for path in paths[:-1])


def test_verify_file_accepts_matching_metadata(tmp_path):
    path = tmp_path / "f.bin"
    path.write_bytes(b"data")
    metadata = ArtifactMetadata(
        artifact_id="a", filename="f.bin", size=4, sha256=_sha(b"data")
    )
    verify_file(path, metadata)
