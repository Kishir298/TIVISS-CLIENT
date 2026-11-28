"""Quarantine for untrusted, unverified or flagged files.

A quarantined file is moved out of the usable download area into an isolated
directory with a JSON sidecar recording why it was quarantined.  Release is
never automatic: it requires an explicit authorization callback that the
caller wires to a policy decision (for example, a TIVISS capability token or
an owner reauthentication result).
"""

from __future__ import annotations

import json
import os
import shutil
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .integrity import safe_filename, sha256_file

PAYLOAD_NAME = "payload.bin"
METADATA_NAME = "metadata.json"


class QuarantineError(Exception):
    """The quarantine operation could not be completed."""


class ReleaseDenied(QuarantineError):
    """The caller's authorization callback refused the release."""


@dataclass(frozen=True)
class QuarantineItem:
    item_id: str
    original_name: str
    sha256: str
    size: int
    reason: str
    scan_outcome: str
    quarantined_at: float
    released_at: float | None = None
    payload: Path | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "item_id": self.item_id,
            "original_name": self.original_name,
            "sha256": self.sha256,
            "size": self.size,
            "reason": self.reason,
            "scan_outcome": self.scan_outcome,
            "quarantined_at": self.quarantined_at,
            "released_at": self.released_at,
        }


class QuarantineStore:
    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _item_dir(self, item_id: str) -> Path:
        if not item_id or any(ch not in "0123456789abcdef" for ch in item_id):
            raise QuarantineError("invalid quarantine item id")
        return self.root / item_id

    def quarantine(
        self,
        path: str | Path,
        *,
        reason: str,
        scan_outcome: str = "NOT_SCANNED",
    ) -> QuarantineItem:
        source = Path(path)
        if not source.is_file():
            raise QuarantineError(f"cannot quarantine missing file: {source}")
        computed = sha256_file(source)
        size = source.stat().st_size
        item_id = uuid.uuid4().hex
        directory = self._item_dir(item_id)
        directory.mkdir(parents=True)
        payload = directory / PAYLOAD_NAME
        shutil.move(str(source), payload)
        item = QuarantineItem(
            item_id=item_id,
            original_name=source.name,
            sha256=computed,
            size=size,
            reason=str(reason)[:500],
            scan_outcome=str(scan_outcome)[:32],
            quarantined_at=time.time(),
            payload=payload,
        )
        self._write_metadata(directory, item)
        try:
            if os.name == "posix":
                directory.chmod(0o700)
                payload.chmod(0o600)
        except OSError:
            pass
        return item

    def _write_metadata(self, directory: Path, item: QuarantineItem) -> None:
        (directory / METADATA_NAME).write_text(
            json.dumps(item.to_dict(), indent=2, sort_keys=True), encoding="utf-8"
        )

    def list_items(self) -> list[QuarantineItem]:
        items: list[QuarantineItem] = []
        for directory in sorted(self.root.iterdir() if self.root.is_dir() else []):
            if not directory.is_dir():
                continue
            metadata_path = directory / METADATA_NAME
            if not metadata_path.is_file():
                continue
            try:
                data = json.loads(metadata_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(data, dict):
                continue
            items.append(
                QuarantineItem(
                    item_id=str(data.get("item_id", directory.name)),
                    original_name=str(data.get("original_name", "")),
                    sha256=str(data.get("sha256", "")),
                    size=int(data.get("size", 0)),
                    reason=str(data.get("reason", "")),
                    scan_outcome=str(data.get("scan_outcome", "")),
                    quarantined_at=float(data.get("quarantined_at", 0)),
                    released_at=data.get("released_at"),
                    payload=directory / PAYLOAD_NAME,
                )
            )
        return items

    def get(self, item_id: str) -> QuarantineItem:
        for item in self.list_items():
            if item.item_id == item_id:
                return item
        raise QuarantineError("quarantine item not found")

    def release(
        self,
        item_id: str,
        *,
        authorize: Callable[[QuarantineItem], bool],
        destination_dir: str | Path,
        override_name: str | None = None,
    ) -> Path:
        """Release a quarantined file after explicit authorization."""
        item = self.get(item_id)
        if item.released_at is not None:
            raise QuarantineError("quarantine item was already released")
        try:
            allowed = authorize(item)
        except Exception as exc:  # authorization failures deny release
            raise ReleaseDenied(f"authorization failed: {exc}") from exc
        if allowed is not True:
            raise ReleaseDenied("release was not authorized")

        destination = Path(destination_dir)
        destination.mkdir(parents=True, exist_ok=True)
        name = safe_filename(override_name or item.original_name)
        target = destination / name
        if target.exists():
            target = destination / f"{uuid.uuid4().hex[:8]}-{name}"
        directory = self._item_dir(item.item_id)
        payload = directory / PAYLOAD_NAME
        if not payload.is_file():
            raise QuarantineError("quarantine payload is missing")
        if sha256_file(payload) != item.sha256:
            raise QuarantineError("quarantine payload failed integrity check")
        shutil.move(str(payload), target)
        released = QuarantineItem(
            item_id=item.item_id,
            original_name=item.original_name,
            sha256=item.sha256,
            size=item.size,
            reason=item.reason,
            scan_outcome=item.scan_outcome,
            quarantined_at=item.quarantined_at,
            released_at=time.time(),
            payload=None,
        )
        self._write_metadata(directory, released)
        return target

    def purge(self, item_id: str) -> None:
        directory = self._item_dir(item_id)
        if not directory.is_dir():
            raise QuarantineError("quarantine item not found")
        shutil.rmtree(directory)


__all__ = [
    "METADATA_NAME",
    "PAYLOAD_NAME",
    "QuarantineError",
    "QuarantineItem",
    "QuarantineStore",
    "ReleaseDenied",
]
