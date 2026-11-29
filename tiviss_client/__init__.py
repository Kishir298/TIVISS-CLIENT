"""T.I.V.I.S.S. device security client.

The package is the device side of the T.I.V.I.S.S. security subsystem:
policy retrieval and revocation handling, durable offline security-event
reporting, verified transfers, optional malware scanning with honest outcomes
and quarantine with authorized release.
"""

from .config import ClientConfig, ConfigError, load_config
from .events import SecurityEventQueue, backoff_delay
from .health import HealthFlushResult, HealthReport, HealthReportQueue
from .integrity import TransferClient, TransferError
from .policy import (
    PolicyBundle,
    PolicyDenied,
    PolicyService,
    PolicyStore,
    PolicyUnavailableError,
)
from .quarantine import QuarantineError, QuarantineStore, ReleaseDenied
from .scanner import (
    ClamAVScanner,
    NullScanner,
    ScanOutcome,
    ScanResult,
    scan_and_classify,
)
from .security import ArtifactDecision, DeviceSecurityClient, SecurityClientError
from .transport import AuthenticationError, HttpTransport, TransportError

__version__ = "0.2.0"

__all__ = [
    "__version__",
    "ArtifactDecision",
    "AuthenticationError",
    "HealthFlushResult",
    "HealthReport",
    "HealthReportQueue",
    "backoff_delay",
    "ClamAVScanner",
    "ClientConfig",
    "ConfigError",
    "DeviceSecurityClient",
    "HttpTransport",
    "NullScanner",
    "PolicyBundle",
    "PolicyDenied",
    "PolicyService",
    "PolicyStore",
    "PolicyUnavailableError",
    "QuarantineError",
    "QuarantineStore",
    "ReleaseDenied",
    "ScanOutcome",
    "ScanResult",
    "SecurityClientError",
    "SecurityEventQueue",
    "TransferClient",
    "TransferError",
    "TransportError",
    "load_config",
    "scan_and_classify",
]
