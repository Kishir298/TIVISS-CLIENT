"""Verified transfers using authenticated C.O.R.E. metadata.

Every download follows the same sequence:

1. Fetch metadata through the authenticated transport
   (``GET /v1/transfers/{id}``) — filename, byte size and SHA-256.
2. Stream the payload into a ``.part`` file inside the staging directory.
3. Verify the received byte count and SHA-256 against the authenticated
   metadata.
4. Only a fully verified file is moved into the download directory.

Incomplete or mismatched downloads never appear as usable files; they are
deleted from staging and reported.  Leftover ``.part`` files from an earlier
interrupted run are discoverable via :meth:`TransferClient.incomplete_files`.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

TRANSFER_META_PATH = "/v1/transfers/{artifact_id}"
TRANSFER_DATA_PATH = "/v1/transfers/{artifact_id}/content"
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")
MAX_ARTIFACT_BYTES = 8 * 1024 * 1024 * 1024  # 8 GiB hard refusal


class TransferError(Exception):
    """A transfer could not be completed."""


class IntegrityError(TransferError):
    """Received bytes do not match the authenticated metadata."""


@dataclass(frozen=True)
class ArtifactMetadata:
    artifact_id: str
    filename: str
    size: int
    sha256: str
    content_type: str = "application/octet-stream"
    version: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ArtifactMetadata:
        if not isinstance(data, dict):
            raise TransferError("transfer metadata must be a JSON object")
        artifact_id = data.get("artifact_id")
        filename = data.get("filename")
        size = data.get("size")
        sha256 = data.get("sha256")
        if not isinstance(artifact_id, str) or not artifact_id:
            raise TransferError("artifact_id is required")
        if not isinstance(filename, str) or not filename.strip():
            raise TransferError("filename is required")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise TransferError("size must be a non-negative integer")
        if size > MAX_ARTIFACT_BYTES:
            raise TransferError("declared artifact size exceeds the client limit")
        if (
            not isinstance(sha256, str)
            or not re.fullmatch(r"[a-f0-9]{64}", sha256)
        ):
            raise TransferError("sha256 must be 64 lowercase hex characters")
        return cls(
            artifact_id=artifact_id,
            filename=filename,
            size=size,
            sha256=sha256,
            content_type=str(data.get("content_type", "application/octet-stream")),
            version=str(data.get("version", "")),
        )


def safe_filename(name: str) -> str:
    """Strip directory components and unsafe characters from a filename."""
    base = Path(name.replace("\\", "/")).name
    base = _SAFE_NAME.sub("_", base).strip("._")
    return base[:120] or "artifact.bin"


def sha256_file(path: str | Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_file(path: str | Path, metadata: ArtifactMetadata) -> None:
    """Raise :class:`IntegrityError` unless ``path`` matches ``metadata``."""
    target = Path(path)
    actual_size = target.stat().st_size
    if actual_size != metadata.size:
        raise IntegrityError(
            f"size mismatch: expected {metadata.size} bytes, received {actual_size}"
        )
    actual_hash = sha256_file(target)
    if actual_hash != metadata.sha256:
        raise IntegrityError("SHA-256 mismatch: the transfer was corrupted or altered")


class TransferClient:
    """Download artifacts that are verified against authenticated metadata."""

    def __init__(
        self,
        transport: Any,
        staging_dir: str | Path,
        downloads_dir: str | Path,
    ) -> None:
        self.transport = transport
        self.staging_dir = Path(staging_dir)
        self.downloads_dir = Path(downloads_dir)

    def metadata(self, artifact_id: str) -> ArtifactMetadata:
        data = self.transport.request(
            "GET", TRANSFER_META_PATH.format(artifact_id=artifact_id)
        )
        metadata = ArtifactMetadata.from_dict(data)
        if metadata.artifact_id != artifact_id:
            raise TransferError("metadata artifact_id does not match the request")
        return metadata

    def download(self, artifact_id: str) -> Path:
        """Download and verify ``artifact_id``; returns the verified path."""
        metadata = self.metadata(artifact_id)
        self.staging_dir.mkdir(parents=True, exist_ok=True)
        self.downloads_dir.mkdir(parents=True, exist_ok=True)
        part = self.staging_dir / f"{artifact_id}.part"
        try:
            self.transport.download_to(
                TRANSFER_DATA_PATH.format(artifact_id=artifact_id),
                part,
                expected_size=metadata.size,
            )
            verify_file(part, metadata)
            destination = self._unique_path(safe_filename(metadata.filename))
            os.replace(part, destination)
            return destination
        except BaseException:
            # Never leave unverified bytes behind.
            try:
                part.unlink()
            except FileNotFoundError:
                pass
            raise

    def _unique_path(self, name: str) -> Path:
        candidate = self.downloads_dir / name
        if not candidate.exists():
            return candidate
        stem, suffix = candidate.stem, candidate.suffix
        for index in range(1, 10_000):
            alternate = self.downloads_dir / f"{stem}-{index}{suffix}"
            if not alternate.exists():
                return alternate
        raise TransferError("could not allocate a unique download filename")

    def incomplete_files(self) -> Iterator[Path]:
        if not self.staging_dir.is_dir():
            return iter(())
        return (path for path in self.staging_dir.glob("*.part") if path.is_file())

    def discard_incomplete(self) -> int:
        """Remove staged partial downloads; returns how many were removed."""
        removed = 0
        for path in list(self.incomplete_files()):
            try:
                shutil.rmtree(path) if path.is_dir() else path.unlink()
                removed += 1
            except FileNotFoundError:
                pass
        return removed


__all__ = [
    "ArtifactMetadata",
    "IntegrityError",
    "MAX_ARTIFACT_BYTES",
    "TRANSFER_DATA_PATH",
    "TRANSFER_META_PATH",
    "TransferClient",
    "TransferError",
    "safe_filename",
    "sha256_file",
    "verify_file",
]
