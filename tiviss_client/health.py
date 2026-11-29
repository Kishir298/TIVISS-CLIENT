"""Bounded, durable health reporting with jittered retry backoff.

Health reports answer "is this device's security stack healthy?" and are
separate from security events: they are low-volume, carry measured metrics
(``None`` when a metric is not measurable), and never claim success for a
sample the device could not take.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .events import backoff_delay
from .transport import TransportError

HEALTH_PATH = "/v1/health/report"
HEALTH_SCHEMA_VERSION = 1
STATUSES = ("ok", "degraded", "failed")


@dataclass(frozen=True)
class HealthReport:
    report_id: str
    component: str
    status: str
    metrics: dict[str, Any] = field(default_factory=dict)
    occurred_at: float = 0.0
    attempts: int = 0

    def to_wire(self) -> dict[str, Any]:
        return {
            "report_id": self.report_id,
            "component": self.component,
            "status": self.status,
            "metrics": dict(self.metrics),
            "occurred_at": self.occurred_at,
        }


@dataclass(frozen=True)
class HealthFlushResult:
    sent: int = 0
    accepted: int = 0
    failed: int = 0


class HealthReportQueue:
    """SQLite-backed health queue with a hard bound and deferred retries."""

    def __init__(
        self,
        path: str | Path,
        *,
        max_reports: int = 500,
        max_attempts: int = 8,
        device_id: str = "",
        backoff_base: float = 30.0,
        backoff_cap: float = 3600.0,
        jitter: Callable[[], float] | None = None,
    ) -> None:
        if max_reports <= 0:
            raise ValueError("max_reports must be > 0")
        if max_attempts <= 0:
            raise ValueError("max_attempts must be > 0")
        self.path = Path(path)
        self.max_reports = max_reports
        self.max_attempts = max_attempts
        self.device_id = device_id
        self.backoff_base = float(backoff_base)
        self.backoff_cap = float(backoff_cap)
        self._jitter = jitter
        self._lock = threading.RLock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(self.path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(
            """
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS health_reports(
              report_id TEXT PRIMARY KEY,
              component TEXT NOT NULL,
              status TEXT NOT NULL,
              metrics TEXT NOT NULL,
              occurred_at REAL NOT NULL,
              attempts INTEGER NOT NULL DEFAULT 0,
              next_attempt_at REAL NOT NULL DEFAULT 0,
              created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS meta(
              key TEXT PRIMARY KEY,
              value INTEGER NOT NULL
            );
            """
        )
        self._db.execute(
            "INSERT OR IGNORE INTO meta(key,value) VALUES('dropped',0)"
        )
        self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> HealthReportQueue:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def enqueue(
        self,
        component: str,
        status: str,
        metrics: dict[str, Any] | None = None,
        *,
        occurred_at: float | None = None,
    ) -> str:
        if not isinstance(component, str) or not component.strip():
            raise ValueError("component must be a non-empty string")
        if status not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}")
        report_id = uuid.uuid4().hex
        now = time.time()
        with self._lock, self._db:
            self._db.execute(
                "INSERT INTO health_reports(report_id,component,status,metrics,"
                "occurred_at,attempts,next_attempt_at,created_at) VALUES(?,?,?,?,?,0,0,?)",
                (
                    report_id,
                    component[:128],
                    status,
                    json.dumps(dict(metrics or {}), separators=(",", ":"), sort_keys=True),
                    float(occurred_at if occurred_at is not None else now),
                    now,
                ),
            )
            rows = self._db.execute(
                "SELECT report_id FROM health_reports ORDER BY created_at ASC, rowid ASC"
            ).fetchall()
            overflow = len(rows) - self.max_reports
            for row in rows[: max(0, overflow)]:
                self._db.execute(
                    "DELETE FROM health_reports WHERE report_id=?", (row["report_id"],)
                )
            if overflow > 0:
                self._db.execute(
                    "UPDATE meta SET value=value+? WHERE key='dropped'", (overflow,)
                )
        return report_id

    def count(self) -> int:
        with self._lock:
            return int(
                self._db.execute("SELECT COUNT(*) FROM health_reports").fetchone()[0]
            )

    def dropped_count(self) -> int:
        with self._lock:
            row = self._db.execute(
                "SELECT value FROM meta WHERE key='dropped'"
            ).fetchone()
        return int(row[0]) if row else 0

    def pending(self, limit: int = 100) -> list[HealthReport]:
        if limit <= 0:
            return []
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM health_reports WHERE next_attempt_at<=? "
                "ORDER BY created_at ASC, rowid ASC LIMIT ?",
                (time.time(), limit),
            ).fetchall()
        return [
            HealthReport(
                report_id=row["report_id"],
                component=row["component"],
                status=row["status"],
                metrics=json.loads(row["metrics"]),
                occurred_at=row["occurred_at"],
                attempts=row["attempts"],
            )
            for row in rows
        ]

    def next_attempt_at(self) -> float | None:
        with self._lock:
            row = self._db.execute(
                "SELECT MIN(next_attempt_at) FROM health_reports"
            ).fetchone()
        return None if row is None or row[0] is None else float(row[0])

    def flush(self, transport: Any, *, limit: int = 100) -> HealthFlushResult:
        reports = self.pending(limit)
        if not reports:
            return HealthFlushResult()
        payload = {
            "schema_version": HEALTH_SCHEMA_VERSION,
            "device_id": self.device_id,
            "reports": [report.to_wire() for report in reports],
            "dropped_since_last_report": self.dropped_count(),
        }
        try:
            response = transport.request(
                "POST",
                HEALTH_PATH,
                payload=payload,
                idempotency_key=reports[0].report_id,
            )
        except TransportError:
            self._defer([report.report_id for report in reports])
            return HealthFlushResult(sent=len(reports), failed=len(reports))

        accepted = response.get("accepted", [])
        accepted_ids = {
            str(item) for item in accepted if isinstance(item, str)
        } if isinstance(accepted, list) else set()
        if not accepted_ids and response.get("ok") is True:
            accepted_ids = {report.report_id for report in reports}
        undelivered = [
            report.report_id
            for report in reports
            if report.report_id not in accepted_ids
        ]
        with self._lock, self._db:
            for report_id in accepted_ids:
                self._db.execute(
                    "DELETE FROM health_reports WHERE report_id=?", (report_id,)
                )
            if undelivered:
                self._db.execute("UPDATE meta SET value=0 WHERE key='dropped'")
        if undelivered:
            self._defer(undelivered)
        return HealthFlushResult(
            sent=len(reports), accepted=len(accepted_ids), failed=len(undelivered)
        )

    def _defer(self, report_ids: list[str]) -> None:
        with self._lock, self._db:
            for report_id in report_ids:
                self._db.execute(
                    "UPDATE health_reports SET attempts=attempts+1 WHERE report_id=?",
                    (report_id,),
                )
                row = self._db.execute(
                    "SELECT attempts FROM health_reports WHERE report_id=?",
                    (report_id,),
                ).fetchone()
                if row is None:
                    continue
                delay = backoff_delay(
                    int(row["attempts"]),
                    base=self.backoff_base,
                    cap=self.backoff_cap,
                    jitter=self._jitter,
                )
                self._db.execute(
                    "UPDATE health_reports SET next_attempt_at=? WHERE report_id=?",
                    (time.time() + delay, report_id),
                )
            self._db.execute(
                "DELETE FROM health_reports WHERE attempts>=?", (self.max_attempts,)
            )


__all__ = [
    "HEALTH_PATH",
    "HEALTH_SCHEMA_VERSION",
    "HealthFlushResult",
    "HealthReport",
    "HealthReportQueue",
    "STATUSES",
]
