"""Optional malware scanning with four honest outcomes.

``CLEAN``      the scanner inspected the file and found nothing.
``DETECTED``   the scanner identified malware.
``ERROR``      a scanner was configured but could not complete the scan.
``NOT_SCANNED`` no scanner is configured, so the file was not inspected.

The distinction matters: an unavailable scanner is **never** reported as
clean.  :func:`scan_and_classify` returns the outcome and callers decide
policy — by default only ``CLEAN`` permits ordinary use.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Protocol

DEFAULT_CLAMD_HOST = "127.0.0.1"
DEFAULT_CLAMD_PORT = 3310
DEFAULT_TIMEOUT = 10.0
_CHUNK = 64 * 1024


class ScanOutcome(str, Enum):
    CLEAN = "CLEAN"
    DETECTED = "DETECTED"
    ERROR = "ERROR"
    NOT_SCANNED = "NOT_SCANNED"


@dataclass(frozen=True)
class ScanResult:
    outcome: ScanOutcome
    scanner: str = ""
    signature: str = ""
    detail: str = ""

    @property
    def is_clean(self) -> bool:
        return self.outcome is ScanOutcome.CLEAN

    def to_dict(self) -> dict[str, str]:
        return {
            "outcome": self.outcome.value,
            "scanner": self.scanner,
            "signature": self.signature,
            "detail": self.detail,
        }


class Scanner(Protocol):
    name: str

    def scan(self, path: str | Path) -> ScanResult: ...


class NullScanner:
    """Explicitly 'no scanner configured' — never reports clean."""

    name = "none"

    def scan(self, path: str | Path) -> ScanResult:
        return ScanResult(
            outcome=ScanOutcome.NOT_SCANNED,
            scanner=self.name,
            detail="no malware scanner is configured on this device",
        )


class ClamAVScanner:
    """ClamAV daemon (clamd) INSTREAM client over TCP.

    The daemon is optional.  Any connection, protocol or timeout failure maps
    to ``ERROR`` — callers must not treat it as ``CLEAN``.
    """

    name = "clamav"

    def __init__(
        self,
        host: str = DEFAULT_CLAMD_HOST,
        port: int = DEFAULT_CLAMD_PORT,
        *,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout

    def scan(self, path: str | Path) -> ScanResult:
        target = Path(path)
        if not target.is_file():
            return ScanResult(
                outcome=ScanOutcome.ERROR,
                scanner=self.name,
                detail="file does not exist",
            )
        try:
            reply = self._instream(target)
        except (OSError, socket.timeout) as exc:
            return ScanResult(
                outcome=ScanOutcome.ERROR,
                scanner=self.name,
                detail=f"clamd unavailable: {exc.__class__.__name__}",
            )
        return self._classify(reply)

    def _instream(self, path: Path) -> bytes:
        with socket.create_connection((self.host, self.port), self.timeout) as conn:
            conn.settimeout(self.timeout)
            conn.sendall(b"zINSTREAM\0")
            with open(path, "rb") as handle:
                for chunk in iter(lambda: handle.read(_CHUNK), b""):
                    conn.sendall(struct.pack("!I", len(chunk)) + chunk)
            conn.sendall(struct.pack("!I", 0))
            chunks: list[bytes] = []
            while True:
                piece = conn.recv(4096)
                if not piece:
                    break
                chunks.append(piece)
                if b"\0" in piece or piece.endswith(b"\n"):
                    break
        return b"".join(chunks).strip(b"\0\n")

    def _classify(self, reply: bytes) -> ScanResult:
        text = reply.decode("utf-8", errors="replace").strip()
        lowered = text.lower()
        if lowered.endswith("ok"):
            return ScanResult(outcome=ScanOutcome.CLEAN, scanner=self.name)
        if lowered.endswith("found"):
            signature = text.rsplit(":", 1)[-1].strip()
            signature = signature[: -len("FOUND")].strip()
            return ScanResult(
                outcome=ScanOutcome.DETECTED,
                scanner=self.name,
                signature=signature[:120],
            )
        return ScanResult(
            outcome=ScanOutcome.ERROR,
            scanner=self.name,
            detail=f"unexpected clamd reply: {text[:160]}",
        )


def scan_and_classify(scanner: Scanner | None, path: str | Path) -> ScanResult:
    """Run ``scanner`` (or report NOT_SCANNED) without ever guessing clean."""
    if scanner is None:
        return NullScanner().scan(path)
    try:
        result = scanner.scan(path)
    except Exception as exc:  # a broken scanner is an error, not a pass
        return ScanResult(
            outcome=ScanOutcome.ERROR,
            scanner=getattr(scanner, "name", "unknown"),
            detail=f"scanner raised {exc.__class__.__name__}",
        )
    if not isinstance(result, ScanResult):
        return ScanResult(
            outcome=ScanOutcome.ERROR,
            scanner=getattr(scanner, "name", "unknown"),
            detail="scanner returned an invalid result",
        )
    return result


__all__ = [
    "ClamAVScanner",
    "DEFAULT_CLAMD_HOST",
    "DEFAULT_CLAMD_PORT",
    "NullScanner",
    "ScanOutcome",
    "ScanResult",
    "Scanner",
    "scan_and_classify",
]
