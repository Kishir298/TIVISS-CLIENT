"""Device-side security facade.

Composes the pieces a T.I.V.I.S.S. endpoint needs for real protected
operations:

* policy retrieval + revocation handling (fail closed),
* durable security-event reporting,
* verified transfers,
* optional malware scanning with honest outcomes,
* quarantine with authorized release.

Policy decisions and quarantine releases both go through C.O.R.E. policy.  A
non-CLEAN scan result never becomes a usable file by default; only an explicit
``allow_unscanned`` opt-in permits an unscanned artifact, and that choice is
recorded as a security event.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .config import ClientConfig
from .events import (
    SEVERITY_ERROR,
    SEVERITY_INFO,
    SEVERITY_WARNING,
    SecurityEventQueue,
)
from .integrity import TransferClient, TransferError
from .policy import (
    PolicyBundle,
    PolicyDenied,
    PolicyService,
    PolicyStore,
    PolicyUnavailableError,
)
from .quarantine import QuarantineItem, QuarantineStore
from .scanner import Scanner, ScanOutcome, ScanResult, scan_and_classify
from .transport import HttpTransport


class SecurityClientError(Exception):
    """A device security operation failed."""


@dataclass(frozen=True)
class ArtifactDecision:
    """Outcome of fetching and vetting one artifact."""

    artifact_id: str
    accepted: bool
    path: Path | None
    scan: ScanResult
    quarantine_item: QuarantineItem | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_id": self.artifact_id,
            "accepted": self.accepted,
            "path": str(self.path) if self.path else None,
            "scan": self.scan.to_dict(),
            "quarantine_item": (
                self.quarantine_item.to_dict() if self.quarantine_item else None
            ),
            "reason": self.reason,
        }


class DeviceSecurityClient:
    """One device's security agent."""

    def __init__(
        self,
        config: ClientConfig,
        *,
        transport: Any | None = None,
        scanner: Scanner | None = None,
        embedded_policy: PolicyBundle | None = None,
        clock: Any = None,
        allow_offline: bool = False,
    ) -> None:
        self.config = config
        config.ensure_state_dir()
        if transport is None and not config.has_credential and not allow_offline:
            raise SecurityClientError(
                "a device credential is required to contact C.O.R.E."
            )
        if transport is None and config.has_credential:
            transport = HttpTransport(
                config.core_url,
                config.credential,
                timeout=config.timeout,
                tls_verify=config.tls_verify,
                ca_file=config.ca_file,
            )
        self.transport = transport
        self.policy = PolicyService(
            None if embedded_policy is not None else transport,
            PolicyStore(config.cache_path),
            embedded=embedded_policy,
            clock=clock,
        )
        self.events = SecurityEventQueue(
            config.event_db_path,
            max_events=config.max_queued_events,
            device_id=config.device_id,
        )
        self.transfers = TransferClient(
            transport, config.staging_dir, config.downloads_dir
        )
        self._transport = transport
        self.quarantine = QuarantineStore(config.quarantine_dir)
        self.scanner = scanner

    # -- policy ------------------------------------------------------------

    def refresh_policy(self) -> PolicyBundle:
        try:
            bundle = self.policy.refresh()
        except PolicyUnavailableError as exc:
            self.events.enqueue(
                "policy.refresh_failed", SEVERITY_WARNING, {"reason": str(exc)}
            )
            raise
        self.events.enqueue(
            "policy.updated",
            SEVERITY_INFO,
            {"policy_version": bundle.policy_version},
        )
        return bundle

    def current_policy(self) -> PolicyBundle:
        return self.policy.current()

    def subject(self) -> str:
        return self.config.device_id or "device"

    def authorize(self, action: str, resource: str) -> bool:
        """Fail-closed authorization for a protected operation."""
        try:
            return self.policy.authorize(
                subject=self.subject(), action=action, resource=resource
            )
        except PolicyDenied as exc:
            self.events.enqueue(
                "policy.denied",
                SEVERITY_WARNING,
                {"action": action, "resource": resource, "reason": exc.reason},
            )
            raise
        except PolicyUnavailableError as exc:
            self.events.enqueue(
                "policy.unavailable",
                SEVERITY_ERROR,
                {"action": action, "reason": str(exc)},
            )
            raise

    # -- events ------------------------------------------------------------

    def record(self, kind: str, severity: str, details: dict[str, Any] | None = None) -> str:
        return self.events.enqueue(kind, severity, details)

    def flush_events(self, *, limit: int = 100):
        if self.transport is None:
            raise SecurityClientError(
                "event delivery requires a configured C.O.R.E. credential"
            )
        return self.events.flush(self.transport, limit=limit)

    # -- artifacts ---------------------------------------------------------

    def fetch_artifact(
        self,
        artifact_id: str,
        *,
        allow_unscanned: bool = False,
        scanner: Scanner | None = None,
    ) -> ArtifactDecision:
        """Download, verify and vet one artifact.

        Order is deliberate: integrity first, then malware scanning, then
        policy.  A failed verification or a non-CLEAN scan quarantines the
        file and is reported; it is never handed to the caller.
        """
        try:
            path = self.transfers.download(artifact_id)
        except TransferError as exc:
            self.events.enqueue(
                "transfer.rejected", SEVERITY_ERROR, {"artifact_id": artifact_id, "reason": str(exc)}
            )
            raise

        result = scan_and_classify(scanner or self.scanner, path)
        if result.outcome is ScanOutcome.CLEAN:
            self.events.enqueue(
                "transfer.verified",
                SEVERITY_INFO,
                {"artifact_id": artifact_id, "scan": result.outcome.value},
            )
            return ArtifactDecision(artifact_id, True, path, result)

        if result.outcome is ScanOutcome.NOT_SCANNED and allow_unscanned:
            self.events.enqueue(
                "transfer.unscanned_allowed",
                SEVERITY_WARNING,
                {"artifact_id": artifact_id},
            )
            return ArtifactDecision(
                artifact_id, True, path, result, reason="unscanned explicitly allowed"
            )

        item = self.quarantine.quarantine(
            path,
            reason=f"scan outcome {result.outcome.value}",
            scan_outcome=result.outcome.value,
        )
        self.events.enqueue(
            "transfer.quarantined",
            SEVERITY_ERROR if result.outcome is ScanOutcome.DETECTED else SEVERITY_WARNING,
            {
                "artifact_id": artifact_id,
                "scan": result.outcome.value,
                "quarantine_id": item.item_id,
            },
        )
        return ArtifactDecision(
            artifact_id,
            False,
            None,
            result,
            quarantine_item=item,
            reason=f"artifact was not accepted ({result.outcome.value})",
        )

    def release_quarantine(
        self,
        item_id: str,
        *,
        destination_dir: str | Path | None = None,
        authorize: Callable[[QuarantineItem], bool] | None = None,
    ) -> Path:
        """Release a quarantined file only after policy authorization."""

        def policy_authorize(candidate: QuarantineItem) -> bool:
            if authorize is not None:
                return bool(authorize(candidate))
            return self.authorize("quarantine.release", candidate.item_id)

        target = self.quarantine.release(
            item_id,
            authorize=policy_authorize,
            destination_dir=destination_dir or self.config.downloads_dir,
        )
        self.events.enqueue(
            "quarantine.released", SEVERITY_WARNING, {"quarantine_id": item_id}
        )
        return target

    # -- lifecycle ---------------------------------------------------------

    def close(self) -> None:
        self.events.close()

    def __enter__(self) -> DeviceSecurityClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


__all__ = [
    "ArtifactDecision",
    "DeviceSecurityClient",
    "SecurityClientError",
]
