"""Client configuration for the T.I.V.I.S.S. security device agent.

Configuration is read from explicit values first, then environment variables,
then a JSON config file.  Secrets (device credentials) are never included in
``repr`` output and are never logged.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field, replace
from pathlib import Path

DEFAULT_CORE_URL = "https://127.0.0.1:8443"
DEFAULT_STATE_DIR = "~/.tiviss"
DEFAULT_TIMEOUT = 10.0


class ConfigError(ValueError):
    """Raised when the client configuration is missing or invalid."""


@dataclass(frozen=True)
class ClientConfig:
    """Effective client configuration.

    ``credential`` is the device bearer credential issued by C.O.R.E. after
    device approval.  It must be treated as a secret: excluded from ``repr``,
    never logged, never written into security events.
    """

    core_url: str = DEFAULT_CORE_URL
    device_id: str = ""
    credential: str = field(default="", repr=False)
    state_dir: Path = field(default_factory=lambda: Path(DEFAULT_STATE_DIR).expanduser())
    timeout: float = DEFAULT_TIMEOUT
    tls_verify: bool = True
    ca_file: str | None = None
    policy_ttl_seconds: int = 300
    max_queued_events: int = 2000

    def __post_init__(self) -> None:
        if not isinstance(self.core_url, str) or not self.core_url.startswith(
            ("https://", "http://")
        ):
            raise ConfigError("core_url must be an http(s) URL")
        if self.core_url.startswith("http://") and self.tls_verify:
            # Plain HTTP with verification enabled is contradictory; make the
            # operator choose explicitly instead of silently downgrading.
            raise ConfigError(
                "core_url uses http:// while tls_verify is enabled; "
                "use https:// or set tls_verify=False explicitly"
            )
        if not isinstance(self.device_id, str):
            raise ConfigError("device_id must be a string")
        if self.timeout <= 0:
            raise ConfigError("timeout must be > 0")
        if self.policy_ttl_seconds <= 0:
            raise ConfigError("policy_ttl_seconds must be > 0")
        if self.max_queued_events <= 0:
            raise ConfigError("max_queued_events must be > 0")
        normalized = Path(self.state_dir).expanduser()
        object.__setattr__(self, "state_dir", normalized)

    @property
    def has_credential(self) -> bool:
        return bool(self.credential)

    @property
    def cache_path(self) -> Path:
        return self.state_dir / "policy.json"

    @property
    def event_db_path(self) -> Path:
        return self.state_dir / "security_events.sqlite3"

    @property
    def quarantine_dir(self) -> Path:
        return self.state_dir / "quarantine"

    @property
    def staging_dir(self) -> Path:
        return self.state_dir / "staging"

    @property
    def downloads_dir(self) -> Path:
        return self.state_dir / "downloads"

    def ensure_state_dir(self) -> Path:
        """Create the state directory with owner-only permissions."""
        self.state_dir.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            try:
                self.state_dir.chmod(0o700)
            except OSError:
                pass
        return self.state_dir

    def with_overrides(self, **changes: object) -> ClientConfig:
        return replace(self, **changes)


def _read_config_file(path: Path) -> dict:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ConfigError(f"could not read config file {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"config file {path} must contain a JSON object")
    return data


def load_config(
    *,
    config_file: str | Path | None = None,
    env: dict[str, str] | None = None,
    **overrides: object,
) -> ClientConfig:
    """Build a :class:`ClientConfig` from file + environment + overrides.

    Precedence: explicit overrides > environment > config file > defaults.
    The credential may be supplied inline (``TIVISS_DEVICE_CREDENTIAL``) or
    through ``TIVISS_CREDENTIAL_FILE``; the file is preferred on shared hosts.
    """
    environ = os.environ if env is None else env
    file_path = Path(
        config_file
        or environ.get("TIVISS_CLIENT_CONFIG", "")
        or Path(DEFAULT_STATE_DIR).expanduser() / "client.json"
    ).expanduser()
    values: dict[str, object] = {}

    file_data = _read_config_file(file_path)
    for key in (
        "core_url",
        "device_id",
        "state_dir",
        "timeout",
        "tls_verify",
        "ca_file",
        "policy_ttl_seconds",
        "max_queued_events",
    ):
        if key in file_data:
            values[key] = file_data[key]
    if "credential" in file_data:
        values["credential"] = file_data["credential"]

    env_map = {
        "TIVISS_CORE_URL": "core_url",
        "TIVISS_DEVICE_ID": "device_id",
        "TIVISS_STATE_DIR": "state_dir",
        "TIVISS_TIMEOUT": "timeout",
        "TIVISS_CA_FILE": "ca_file",
        "TIVISS_POLICY_TTL": "policy_ttl_seconds",
    }
    for env_key, field_name in env_map.items():
        raw = environ.get(env_key)
        if raw:
            values[field_name] = raw
    if environ.get("TIVISS_TLS_VERIFY"):
        values["tls_verify"] = environ["TIVISS_TLS_VERIFY"].strip().lower() in (
            "1",
            "true",
            "yes",
            "on",
        )
    if environ.get("TIVISS_DEVICE_CREDENTIAL"):
        values["credential"] = environ["TIVISS_DEVICE_CREDENTIAL"]
    credential_file = environ.get("TIVISS_CREDENTIAL_FILE")
    if credential_file and "credential" not in overrides:
        try:
            values["credential"] = Path(credential_file).expanduser().read_text(
                encoding="utf-8"
            ).strip()
        except OSError as exc:
            raise ConfigError(
                f"could not read credential file {credential_file}: {exc}"
            ) from exc

    for key, value in overrides.items():
        if value is not None:
            values[key] = value

    # Coerce string values that come from env/file into their typed forms.
    if "timeout" in values and not isinstance(values["timeout"], float):
        try:
            values["timeout"] = float(str(values["timeout"]))
        except ValueError as exc:
            raise ConfigError("timeout must be a number") from exc
    if "policy_ttl_seconds" in values and not isinstance(
        values["policy_ttl_seconds"], int
    ):
        try:
            values["policy_ttl_seconds"] = int(str(values["policy_ttl_seconds"]))
        except ValueError as exc:
            raise ConfigError("policy_ttl_seconds must be an integer") from exc
    if "max_queued_events" in values and not isinstance(
        values["max_queued_events"], int
    ):
        try:
            values["max_queued_events"] = int(str(values["max_queued_events"]))
        except ValueError as exc:
            raise ConfigError("max_queued_events must be an integer") from exc
    if "tls_verify" in values and not isinstance(values["tls_verify"], bool):
        values["tls_verify"] = str(values["tls_verify"]).strip().lower() in (
            "1",
            "true",
            "yes",
            "on",
        )
    if "state_dir" in values:
        values["state_dir"] = Path(str(values["state_dir"]))
    if "ca_file" in values and values["ca_file"] in ("", None):
        values["ca_file"] = None

    return ClientConfig(**values)  # type: ignore[arg-type]


__all__ = [
    "ClientConfig",
    "ConfigError",
    "DEFAULT_CORE_URL",
    "DEFAULT_STATE_DIR",
    "DEFAULT_TIMEOUT",
    "load_config",
]
