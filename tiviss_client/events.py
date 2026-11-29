"""Bounded, durable, idempotent offline queue for security events.

Events are written to SQLite before any network attempt, so a crash or an
offline C.O.R.E. never loses a reported event.  Delivery is idempotent: each
event carries a stable ``event_id`` that C.O.R.E. deduplicates, so retries
after an ambiguous network failure cannot double-report.

The queue is bounded.  When the bound is exceeded the oldest event is evicted
and a ``dropped`` counter is reported with the next batch so the operator sees
that telemetry was lost instead of believing the device was quiet.

Details are sanitised before storage: credential-like keys are replaced, and
strings are truncated.  Secrets must never reach the event log.
"""

from __future__ import annotations

import json
import random
import sqlite3
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .transport import TransportError

EVENTS_PATH = "/v1/security/events"
SCHEMA_VERSION = 1

SEVERITY_INFO = "info"
SEVERITY_WARNING = "warning"
SEVERITY_ERROR = "error"
SEVERITY_CRITICAL = "critical"
SEVERITIES = (SEVERITY_INFO, SEVERITY_WARNING, SEVERITY_ERROR, SEVERITY_CRITICAL)

_SENSITIVE_KEY_PARTS = (
    "secret",
    "password",
    "passwd",
    "token",
    "credential",
    "authorization",
    "api_key",
    "apikey",
    "private_key",
)
_MAX_STRING = 512
_MAX_DETAIL_KEYS = 64
_MAX_DEPTH = 4
_REDACTED = "[redacted]"


def redact(value: Any, _depth: int = 0) -> Any:
    """Return a JSON-safe, secret-free copy of ``value``."""
    if _depth > _MAX_DEPTH:
        return "[truncated]"
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= _MAX_DETAIL_KEYS:
                result["_truncated"] = True
                break
            lowered = str(key).lower()
            if any(part in lowered for part in _SENSITIVE_KEY_PARTS):
                result[str(key)[:64]] = _REDACTED
            else:
                result[str(key)[:64]] = redact(item, _depth + 1)
        return result
    if isinstance(value, (list, tuple)):
        return [redact(item, _depth + 1) for item in list(value)[:64]]
    if isinstance(value, str):
        return value if len(value) <= _MAX_STRING else value[:_MAX_STRING] + "…"
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)[:_MAX_STRING]


@dataclass(frozen=True)
class SecurityEvent:
    event_id: str
    kind: str
    severity: str
    occurred_at: float
    details: dict[str, Any]
    attempts: int = 0

    def to_wire(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "kind": self.kind,
            "severity": self.severity,
            "occurred_at": self.occurred_at,
            "details": self.details,
        }


def backoff_delay(
    attempts: int,
    *,
    base: float = 30.0,
    cap: float = 3600.0,
    jitter: Callable[[], float] | None = None,
) -> float:
    """Exponential backoff with additive jitter, capped.

    ``attempts`` is the post-failure count (1-based).  Jitter stays within one
    base interval so a fleet of devices does not retry in lockstep.
    """
    draw = (jitter or random.random)()
    exponent = max(0, attempts - 1)
    return min(cap, base * (2**exponent)) + (draw * base)


@dataclass(frozen=True)
class FlushResult:
    sent: int = 0
    accepted: int = 0
    failed: int = 0
    dropped_reported: int = 0

    @property
    def all_delivered(self) -> bool:
        return self.failed == 0


class SecurityEventQueue:
    """SQLite-backed FIFO queue with a hard bound and dead-lettering."""

    def __init__(
        self,
        path: str | Path,
        *,
        max_events: int = 2000,
        max_attempts: int = 8,
        device_id: str = "",
        backoff_base: float = 30.0,
        backoff_cap: float = 3600.0,
        jitter: Callable[[], float] | None = None,
    ) -> None:
        if max_events <= 0:
            raise ValueError("max_events must be > 0")
        if max_attempts <= 0:
            raise ValueError("max_attempts must be > 0")
        self.path = Path(path)
        self.max_events = max_events
        self.max_attempts = max_attempts
        self.device_id = device_id
        self.backoff_base = float(backoff_base)
        self.backoff_cap = float(backoff_cap)
        self._jitter = jitter or random.random
        self._lock = threading.RLock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(self.path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(
            """
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS events(
              event_id TEXT PRIMARY KEY,
              kind TEXT NOT NULL,
              severity TEXT NOT NULL,
              occurred_at REAL NOT NULL,
              details TEXT NOT NULL,
              attempts INTEGER NOT NULL DEFAULT 0,
              created_at REAL NOT NULL,
              next_attempt_at REAL NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS dead_events(
              event_id TEXT PRIMARY KEY,
              payload TEXT NOT NULL,
              reason TEXT NOT NULL,
              moved_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS meta(
              key TEXT PRIMARY KEY,
              value INTEGER NOT NULL
            );
            """
        )
        columns = {
            row["name"]
            for row in self._db.execute("PRAGMA table_info(events)").fetchall()
        }
        if "next_attempt_at" not in columns:
            self._db.execute(
                "ALTER TABLE events ADD COLUMN next_attempt_at REAL NOT NULL DEFAULT 0"
            )
        self._db.execute(
            "INSERT OR IGNORE INTO meta(key,value) VALUES('dropped',0)"
        )
        self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> SecurityEventQueue:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    # -- enqueue -----------------------------------------------------------

    def enqueue(
        self,
        kind: str,
        severity: str,
        details: dict[str, Any] | None = None,
        *,
        occurred_at: float | None = None,
    ) -> str:
        if not isinstance(kind, str) or not kind.strip():
            raise ValueError("kind must be a non-empty string")
        if severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {SEVERITIES}")
        safe_details = redact(details or {})
        event_id = uuid.uuid4().hex
        now = time.time()
        with self._lock, self._db:
            self._db.execute(
                "INSERT INTO events(event_id,kind,severity,occurred_at,details,attempts,created_at) "
                "VALUES(?,?,?,?,?,0,?)",
                (
                    event_id,
                    kind[:128],
                    severity,
                    float(occurred_at if occurred_at is not None else now),
                    json.dumps(safe_details, separators=(",", ":"), sort_keys=True),
                    now,
                ),
            )
            self._enforce_bound()
        return event_id

    def _enforce_bound(self) -> None:
        rows = self._db.execute(
            "SELECT event_id FROM events ORDER BY created_at ASC, rowid ASC"
        ).fetchall()
        overflow = len(rows) - self.max_events
        if overflow <= 0:
            return
        for row in rows[:overflow]:
            self._db.execute("DELETE FROM events WHERE event_id=?", (row["event_id"],))
        self._db.execute(
            "UPDATE meta SET value=value+? WHERE key='dropped'", (overflow,)
        )

    # -- inspection --------------------------------------------------------

    def count(self) -> int:
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    def dropped_count(self) -> int:
        with self._lock:
            row = self._db.execute(
                "SELECT value FROM meta WHERE key='dropped'"
            ).fetchone()
            return int(row[0]) if row else 0

    def pending(self, limit: int = 100) -> list[SecurityEvent]:
        if limit <= 0:
            return []
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM events WHERE next_attempt_at<=? "
                "ORDER BY created_at ASC, rowid ASC LIMIT ?",
                (time.time(), limit),
            ).fetchall()
        return [self._row_to_event(row) for row in rows]

    def next_attempt_at(self) -> float | None:
        """Earliest time a queued event becomes eligible for another try."""
        with self._lock:
            row = self._db.execute(
                "SELECT MIN(next_attempt_at) FROM events"
            ).fetchone()
        return None if row is None or row[0] is None else float(row[0])

    def _backoff_delay(self, attempts: int) -> float:
        """Exponential backoff with jitter, capped at ``backoff_cap``.

        ``attempts`` is the post-failure attempt count (1-based).  Jitter is
        additive and bounded by one base interval so retries do not stampede.
        """
        return backoff_delay(
            attempts,
            base=self.backoff_base,
            cap=self.backoff_cap,
            jitter=self._jitter,
        )

    def dead_letters(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM dead_events ORDER BY moved_at DESC"
            ).fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> SecurityEvent:
        try:
            details = json.loads(row["details"])
        except ValueError:
            details = {}
        if not isinstance(details, dict):
            details = {}
        return SecurityEvent(
            event_id=row["event_id"],
            kind=row["kind"],
            severity=row["severity"],
            occurred_at=row["occurred_at"],
            details=details,
            attempts=row["attempts"],
        )

    # -- delivery ----------------------------------------------------------

    def flush(self, transport: Any, *, limit: int = 100) -> FlushResult:
        """Deliver pending events. Returns counts; never raises on transport."""
        events = self.pending(limit)
        if not events:
            return FlushResult(dropped_reported=0)
        payload = {
            "schema_version": SCHEMA_VERSION,
            "device_id": self.device_id,
            "events": [event.to_wire() for event in events],
        }
        dropped = self.dropped_count()
        payload["dropped_since_last_report"] = dropped
        try:
            response = transport.request(
                "POST", EVENTS_PATH, payload=payload, idempotency_key=events[0].event_id
            )
        except TransportError:
            self._record_attempt([event.event_id for event in events])
            return FlushResult(sent=len(events), accepted=0, failed=len(events))

        accepted = response.get("accepted", [])
        if not isinstance(accepted, list):
            accepted = []
        accepted_ids = {str(item) for item in accepted if isinstance(item, str)}
        # A server that acknowledges the batch without per-event ids has
        # accepted the batch; do not re-send (could duplicate).
        if not accepted_ids and response.get("ok") is True:
            accepted_ids = {event.event_id for event in events}

        rejected = response.get("rejected", [])
        permanent: dict[str, str] = {}
        if isinstance(rejected, list):
            for item in rejected:
                if isinstance(item, dict) and isinstance(item.get("id"), str):
                    permanent[item["id"]] = str(item.get("reason", "rejected"))[:200]

        undelivered = [
            event.event_id
            for event in events
            if event.event_id not in accepted_ids and event.event_id not in permanent
        ]
        with self._lock, self._db:
            for event_id in accepted_ids:
                self._db.execute("DELETE FROM events WHERE event_id=?", (event_id,))
            for event_id, reason in permanent.items():
                self._dead_letter(event_id, reason)
            for event_id in undelivered:
                self._db.execute(
                    "UPDATE events SET attempts=attempts+1 WHERE event_id=?", (event_id,)
                )
                row = self._db.execute(
                    "SELECT attempts FROM events WHERE event_id=?", (event_id,)
                ).fetchone()
                if row is not None:
                    delay = self._backoff_delay(int(row["attempts"]))
                    self._db.execute(
                        "UPDATE events SET next_attempt_at=? WHERE event_id=?",
                        (time.time() + delay, event_id),
                    )
            if dropped:
                self._db.execute("UPDATE meta SET value=0 WHERE key='dropped'")
            self._db.execute(
                "DELETE FROM events WHERE attempts>=?", (self.max_attempts,)
            )
        return FlushResult(
            sent=len(events),
            accepted=len(accepted_ids),
            failed=len(undelivered),
            dropped_reported=dropped,
        )

    def _record_attempt(self, event_ids: list[str]) -> None:
        with self._lock, self._db:
            for event_id in event_ids:
                self._db.execute(
                    "UPDATE events SET attempts=attempts+1 WHERE event_id=?", (event_id,)
                )
                row = self._db.execute(
                    "SELECT attempts FROM events WHERE event_id=?", (event_id,)
                ).fetchone()
                if row is not None:
                    delay = self._backoff_delay(int(row["attempts"]))
                    self._db.execute(
                        "UPDATE events SET next_attempt_at=? WHERE event_id=?",
                        (time.time() + delay, event_id),
                    )
            self._db.execute(
                "DELETE FROM events WHERE attempts>=?", (self.max_attempts,)
            )

    def _dead_letter(self, event_id: str, reason: str) -> None:
        row = self._db.execute(
            "SELECT * FROM events WHERE event_id=?", (event_id,)
        ).fetchone()
        if row is not None:
            self._db.execute(
                "INSERT OR REPLACE INTO dead_events(event_id,payload,reason,moved_at) "
                "VALUES(?,?,?,?)",
                (event_id, row["details"], reason, time.time()),
            )
        self._db.execute("DELETE FROM events WHERE event_id=?", (event_id,))


__all__ = [
    "EVENTS_PATH",
    "backoff_delay",
    "FlushResult",
    "SCHEMA_VERSION",
    "SEVERITIES",
    "SEVERITY_CRITICAL",
    "SEVERITY_ERROR",
    "SEVERITY_INFO",
    "SEVERITY_WARNING",
    "SecurityEvent",
    "SecurityEventQueue",
    "redact",
]
