"""Versioned security-policy retrieval, caching and fail-closed evaluation.

The wire contract is the ``security.policy`` v1 document served by C.O.R.E.:

.. code-block:: json

    {
      "schema_version": 1,
      "policy_version": "2026-11-28.1",
      "issued_at": 1764374400,
      "expires_at": 1764374700,
      "allow": ["memory.read"],
      "deny": ["memory.write"],
      "rules": [{"effect": "allow", "action": "file.read",
                 "subject": "*", "resource": "*"}],
      "revoked_capabilities": [{"jti": "...", "reason": "device revoked"}]
    }

Evaluation is deny-wins.  A missing, malformed or expired policy is a denial:
:class:`PolicyUnavailableError` is raised rather than falling back to a
permissive default.  An explicitly configured embedded policy is the only
alternative source of truth, and it must be supplied by the caller.
"""

from __future__ import annotations

import fnmatch
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .transport import TransportError

SCHEMA_VERSION = 1
POLICY_PATH = "/v1/security/policy"

EFFECT_ALLOW = "allow"
EFFECT_DENY = "deny"


class PolicyError(Exception):
    """The policy document is malformed."""


class PolicyUnavailableError(Exception):
    """No usable policy is available — callers must fail closed."""


class PolicyDenied(Exception):
    """An action was denied by policy."""

    def __init__(self, action: str, resource: str, reason: str) -> None:
        self.action = action
        self.resource = resource
        self.reason = reason
        super().__init__(f"policy denied {action!r} on {resource!r}: {reason}")


def _action_matches(pattern: str, action: str) -> bool:
    if pattern == "*":
        return True
    if pattern.endswith(".*"):
        return action == pattern[:-2] or action.startswith(pattern[:-1])
    return action == pattern


def _require_int(data: dict[str, Any], key: str) -> int:
    value = data.get(key)
    if not isinstance(value, int) or isinstance(value, bool):
        raise PolicyError(f"{key} must be an integer timestamp")
    return value


def _string_list(data: dict[str, Any], key: str) -> tuple[str, ...]:
    raw = data.get(key, [])
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise PolicyError(f"{key} must be a list of strings")
    return tuple(raw)


@dataclass(frozen=True)
class Rule:
    effect: str
    action: str
    subject: str = "*"
    resource: str = "*"

    def matches(self, subject: str, action: str, resource: str) -> bool:
        if not _action_matches(self.action, action):
            return False
        if not fnmatch.fnmatchcase(subject, self.subject):
            return False
        return fnmatch.fnmatchcase(resource, self.resource)


@dataclass(frozen=True)
class PolicyBundle:
    """A verified policy document plus its revocations."""

    policy_version: str
    issued_at: int
    expires_at: int
    allow: tuple[str, ...] = ()
    deny: tuple[str, ...] = ()
    rules: tuple[Rule, ...] = ()
    revoked_capabilities: tuple[dict[str, Any], ...] = ()
    schema_version: int = SCHEMA_VERSION
    fetched_at: int = field(default_factory=lambda: int(time.time()))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PolicyBundle:
        if not isinstance(data, dict):
            raise PolicyError("policy must be a JSON object")
        schema_version = data.get("schema_version")
        if schema_version != SCHEMA_VERSION:
            raise PolicyError(
                f"unsupported policy schema_version {schema_version!r}; "
                f"expected {SCHEMA_VERSION}"
            )
        policy_version = data.get("policy_version")
        if not isinstance(policy_version, str) or not policy_version:
            raise PolicyError("policy_version must be a non-empty string")
        issued_at = _require_int(data, "issued_at")
        expires_at = _require_int(data, "expires_at")
        if expires_at <= issued_at:
            raise PolicyError("expires_at must be greater than issued_at")
        raw_rules = data.get("rules", [])
        if not isinstance(raw_rules, list):
            raise PolicyError("rules must be a list")
        rules: list[Rule] = []
        for entry in raw_rules:
            if not isinstance(entry, dict):
                raise PolicyError("each rule must be an object")
            effect = entry.get("effect")
            if effect not in (EFFECT_ALLOW, EFFECT_DENY):
                raise PolicyError("rule effect must be 'allow' or 'deny'")
            action = entry.get("action")
            if not isinstance(action, str) or not action:
                raise PolicyError("rule action must be a non-empty string")
            rules.append(
                Rule(
                    effect=effect,
                    action=action,
                    subject=str(entry.get("subject", "*")),
                    resource=str(entry.get("resource", "*")),
                )
            )
        revocations = data.get("revoked_capabilities", [])
        if not isinstance(revocations, list) or not all(
            isinstance(item, dict) for item in revocations
        ):
            raise PolicyError("revoked_capabilities must be a list of objects")
        return cls(
            policy_version=policy_version,
            issued_at=issued_at,
            expires_at=expires_at,
            allow=_string_list(data, "allow"),
            deny=_string_list(data, "deny"),
            rules=tuple(rules),
            revoked_capabilities=tuple(revocations),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "policy_version": self.policy_version,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "allow": list(self.allow),
            "deny": list(self.deny),
            "rules": [
                {
                    "effect": rule.effect,
                    "action": rule.action,
                    "subject": rule.subject,
                    "resource": rule.resource,
                }
                for rule in self.rules
            ],
            "revoked_capabilities": [dict(item) for item in self.revoked_capabilities],
            "fetched_at": self.fetched_at,
        }

    def is_expired(self, now: int | None = None) -> bool:
        return (now or int(time.time())) >= self.expires_at

    def decide(self, *, subject: str, action: str, resource: str) -> tuple[bool, str]:
        """Return ``(allowed, reason)``; deny wins, default deny."""
        for rule in self.rules:
            if rule.effect == EFFECT_DENY and rule.matches(subject, action, resource):
                return False, f"explicit deny rule for {rule.action}"
        for pattern in self.deny:
            if _action_matches(pattern, action):
                return False, f"explicit deny for {action}"
        for rule in self.rules:
            if rule.effect == EFFECT_ALLOW and rule.matches(subject, action, resource):
                return True, f"explicit allow rule for {rule.action}"
        for pattern in self.allow:
            if _action_matches(pattern, action):
                return True, f"explicit allow for {action}"
        return False, "default deny (no matching rule)"

    def is_revoked(self, capability_id: str) -> bool:
        return any(
            item.get("jti") == capability_id for item in self.revoked_capabilities
        )

    def revoked_ids(self) -> frozenset[str]:
        return frozenset(
            str(item["jti"])
            for item in self.revoked_capabilities
            if isinstance(item.get("jti"), str)
        )


class PolicyStore:
    """Durable, atomic policy cache (one JSON document)."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def load(self) -> PolicyBundle | None:
        if not self.path.is_file():
            return None
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        try:
            return PolicyBundle.from_dict(data)
        except PolicyError:
            return None

    def save(self, bundle: PolicyBundle) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        payload = json.dumps(bundle.to_dict(), indent=2, sort_keys=True)
        tmp.write_text(payload, encoding="utf-8")
        try:
            if os.name == "posix":
                tmp.chmod(0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)

    def clear(self) -> None:
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass


class PolicyService:
    """Fetch, cache and evaluate security policy.

    ``transport`` must expose ``request(method, path, ...)`` (the
    :class:`~tiviss_client.transport.HttpTransport` contract).  Callers can
    inject an explicitly configured embedded bundle instead of a remote
    policy service; the embedded bundle is still subject to expiry checks and
    is never a silent fallback from a failed remote fetch.
    """

    def __init__(
        self,
        transport: Any | None,
        store: PolicyStore,
        *,
        embedded: PolicyBundle | None = None,
        clock: Any = None,
    ) -> None:
        self.transport = transport
        self.store = store
        self.embedded = embedded
        self._clock = clock or (lambda: int(time.time()))

    def _now(self) -> int:
        return int(self._clock())

    def current(self) -> PolicyBundle:
        """Return a usable bundle or raise :class:`PolicyUnavailableError`."""
        if self.embedded is not None:
            if self.embedded.is_expired(self._now()):
                raise PolicyUnavailableError("embedded policy has expired")
            return self.embedded
        if self.transport is None:
            raise PolicyUnavailableError(
                "no policy source is configured (offline client)"
            )
        cached = self.store.load()
        if cached is None:
            raise PolicyUnavailableError("no cached security policy")
        if cached.is_expired(self._now()):
            raise PolicyUnavailableError("cached security policy has expired")
        return cached

    def refresh(self) -> PolicyBundle:
        """Fetch a fresh bundle and persist it.

        Raises :class:`PolicyUnavailableError` on transport failure; the
        previous (possibly expired) cache is left untouched.
        """
        if self.transport is None:
            raise PolicyUnavailableError("no remote policy transport configured")
        try:
            data = self.transport.request("GET", POLICY_PATH)
        except TransportError as exc:
            raise PolicyUnavailableError(str(exc)) from exc
        bundle = PolicyBundle.from_dict(data)
        if bundle.is_expired(self._now()):
            raise PolicyUnavailableError("C.O.R.E. returned an expired policy")
        self.store.save(bundle)
        return bundle

    def authorize(
        self, *, subject: str, action: str, resource: str, raise_on_deny: bool = True
    ) -> bool:
        """Fail-closed authorization check for a protected operation."""
        bundle = self.current()
        allowed, reason = bundle.decide(
            subject=subject, action=action, resource=resource
        )
        if not allowed and raise_on_deny:
            raise PolicyDenied(action, resource, reason)
        return allowed

    def revocation_set(self) -> frozenset[str]:
        try:
            return self.current().revoked_ids()
        except PolicyUnavailableError:
            return frozenset()


__all__ = [
    "EFFECT_ALLOW",
    "EFFECT_DENY",
    "POLICY_PATH",
    "PolicyBundle",
    "PolicyDenied",
    "PolicyError",
    "PolicyService",
    "PolicyStore",
    "PolicyUnavailableError",
    "Rule",
    "SCHEMA_VERSION",
]
