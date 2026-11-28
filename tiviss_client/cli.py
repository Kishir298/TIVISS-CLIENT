"""Command line entry point for the TIVISS security client."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .config import ClientConfig, ConfigError, load_config
from .events import SEVERITIES
from .policy import PolicyDenied, PolicyUnavailableError
from .quarantine import QuarantineError, ReleaseDenied
from .security import DeviceSecurityClient, SecurityClientError
from .transport import AuthenticationError, TransportError

EXIT_OK = 0
EXIT_FAIL = 1
MINIMUM_PYTHON = (3, 10)


def cmd_version(args: argparse.Namespace) -> int:
    print(f"tiviss-client {__version__} (python {sys.version.split()[0]})")
    return EXIT_OK


def cmd_doctor(args: argparse.Namespace) -> int:
    ok = True
    current = sys.version_info[:2]
    supported = current >= MINIMUM_PYTHON
    minimum = f"{MINIMUM_PYTHON[0]}.{MINIMUM_PYTHON[1]}"
    print(f"[{'ok' if supported else 'FAIL'}] python {current[0]}.{current[1]} (need {minimum})")
    ok = ok and supported
    print(f"[ok] tiviss_client {__version__}")
    root = Path(args.root)
    host = root / "TIVISS-HOST" / "pyproject.toml"
    if host.is_file():
        print("[ok] TIVISS-HOST sibling checkout (workspace)")
    else:
        print("[--] TIVISS-HOST sibling checkout not present")

    try:
        config = _config(args)
    except ConfigError as exc:
        print(f"[FAIL] configuration: {exc}")
        return EXIT_FAIL
    print(f"[ok] state dir {config.state_dir}")
    print(f"[{'ok' if config.tls_verify else 'WARN'}] TLS verification")
    if config.has_credential:
        print("[ok] device credential present (value not shown)")
    else:
        print("[--] device credential not configured")
    cached = config.cache_path.is_file()
    print(f"[{'ok' if cached else '--'}] cached policy")
    return EXIT_OK if ok else EXIT_FAIL


def _config(args: argparse.Namespace) -> ClientConfig:
    overrides: dict[str, object] = {}
    if getattr(args, "state_dir", None):
        overrides["state_dir"] = Path(args.state_dir)
    if getattr(args, "core_url", None):
        overrides["core_url"] = args.core_url
    if getattr(args, "device_id", None):
        overrides["device_id"] = args.device_id
    return load_config(config_file=getattr(args, "config", None), **overrides)


def _client(
    args: argparse.Namespace, *, offline: bool = False
) -> DeviceSecurityClient:
    return DeviceSecurityClient(_config(args), allow_offline=offline)


def _fail(message: str) -> int:
    print(f"error: {message}", file=sys.stderr)
    return EXIT_FAIL


def cmd_policy_show(args: argparse.Namespace) -> int:
    client = _client(args, offline=True)
    try:
        bundle = client.current_policy()
    except PolicyUnavailableError as exc:
        return _fail(f"no usable policy: {exc}")
    finally:
        client.close()
    print(f"policy_version: {bundle.policy_version}")
    print(f"schema_version: {bundle.schema_version}")
    print(f"expires_at: {bundle.expires_at}")
    print(f"allow: {', '.join(bundle.allow) or '(none)'}")
    print(f"deny: {', '.join(bundle.deny) or '(none)'}")
    print(f"revoked_capabilities: {len(bundle.revoked_capabilities)}")
    return EXIT_OK


def cmd_policy_refresh(args: argparse.Namespace) -> int:
    client = _client(args)
    try:
        bundle = client.refresh_policy()
    except (PolicyUnavailableError, TransportError) as exc:
        return _fail(f"policy refresh failed: {exc}")
    finally:
        client.close()
    print(f"policy refreshed: {bundle.policy_version}")
    return EXIT_OK


def cmd_events_list(args: argparse.Namespace) -> int:
    client = _client(args, offline=True)
    try:
        pending = client.events.pending(args.limit)
        dropped = client.events.dropped_count()
    finally:
        client.close()
    for event in pending:
        print(
            f"{event.event_id} {event.severity:<8} {event.kind} attempts={event.attempts}"
        )
    print(f"pending: {len(pending)} (dropped since last report: {dropped})")
    return EXIT_OK


def cmd_events_enqueue(args: argparse.Namespace) -> int:
    client = _client(args, offline=True)
    try:
        event_id = client.record(args.kind, args.severity, {"source": "cli"})
    finally:
        client.close()
    print(event_id)
    return EXIT_OK


def cmd_events_flush(args: argparse.Namespace) -> int:
    client = _client(args)
    try:
        result = client.flush_events(limit=args.limit)
    except (TransportError, AuthenticationError) as exc:
        return _fail(f"event delivery failed: {exc}")
    finally:
        client.close()
    print(
        f"sent={result.sent} accepted={result.accepted} "
        f"failed={result.failed} dropped_reported={result.dropped_reported}"
    )
    return EXIT_OK if result.all_delivered else EXIT_FAIL


def cmd_transfer_fetch(args: argparse.Namespace) -> int:
    client = _client(args)
    try:
        decision = client.fetch_artifact(
            args.artifact_id, allow_unscanned=args.allow_unscanned
        )
    except (TransportError, AuthenticationError, PolicyUnavailableError) as exc:
        return _fail(f"transfer failed: {exc}")
    finally:
        client.close()
    print(f"scan: {decision.scan.outcome.value} ({decision.scan.scanner or 'none'})")
    if decision.accepted:
        print(f"accepted: {decision.path}")
        return EXIT_OK
    print(f"rejected: {decision.reason}")
    if decision.quarantine_item:
        print(f"quarantined: {decision.quarantine_item.item_id}")
    return EXIT_FAIL


def cmd_quarantine_list(args: argparse.Namespace) -> int:
    client = _client(args, offline=True)
    try:
        items = client.quarantine.list_items()
    finally:
        client.close()
    for item in items:
        released = "released" if item.released_at else "held"
        print(f"{item.item_id} {released:<8} {item.scan_outcome:<11} {item.original_name}")
    print(f"items: {len(items)}")
    return EXIT_OK


def cmd_quarantine_release(args: argparse.Namespace) -> int:
    client = _client(args)
    try:
        target = client.release_quarantine(args.item_id)
    except (ReleaseDenied, QuarantineError) as exc:
        return _fail(f"release refused: {exc}")
    except (PolicyDenied, PolicyUnavailableError) as exc:
        return _fail(f"release not authorized: {exc}")
    finally:
        client.close()
    print(f"released: {target}")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tiviss-client",
        description="T.I.V.I.S.S. device security client.",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    parser.add_argument("--config", help="Path to client.json")
    parser.add_argument("--state-dir", help="Override the local state directory")
    parser.add_argument("--core-url", help="Override the C.O.R.E. base URL")
    parser.add_argument("--device-id", help="Override the device identifier")
    sub = parser.add_subparsers(dest="command", required=True)

    version = sub.add_parser("version", help="Show the client library version")
    version.set_defaults(func=cmd_version)

    doctor = sub.add_parser("doctor", help="Check the local client environment")
    doctor.add_argument(
        "--root", default=".", help="Workspace root used to find TIVISS-HOST"
    )
    doctor.set_defaults(func=cmd_doctor)

    policy = sub.add_parser("policy", help="Inspect or refresh security policy")
    policy_sub = policy.add_subparsers(dest="policy_command", required=True)
    show = policy_sub.add_parser("show", help="Show the cached policy")
    show.set_defaults(func=cmd_policy_show)
    refresh = policy_sub.add_parser("refresh", help="Fetch a fresh policy")
    refresh.set_defaults(func=cmd_policy_refresh)

    events = sub.add_parser("events", help="Manage offline security events")
    events_sub = events.add_subparsers(dest="events_command", required=True)
    listing = events_sub.add_parser("list", help="List pending events")
    listing.add_argument("--limit", type=int, default=50)
    listing.set_defaults(func=cmd_events_list)
    enqueue = events_sub.add_parser("enqueue", help="Queue a local event")
    enqueue.add_argument("kind")
    enqueue.add_argument("--severity", choices=SEVERITIES, default="info")
    enqueue.set_defaults(func=cmd_events_enqueue)
    flush = events_sub.add_parser("flush", help="Deliver pending events")
    flush.add_argument("--limit", type=int, default=100)
    flush.set_defaults(func=cmd_events_flush)

    transfer = sub.add_parser("transfer", help="Fetch a verified artifact")
    transfer_sub = transfer.add_subparsers(dest="transfer_command", required=True)
    fetch = transfer_sub.add_parser("fetch", help="Download and vet an artifact")
    fetch.add_argument("artifact_id")
    fetch.add_argument(
        "--allow-unscanned",
        action="store_true",
        help="Accept an artifact when no scanner is configured",
    )
    fetch.set_defaults(func=cmd_transfer_fetch)

    quarantine = sub.add_parser("quarantine", help="Inspect or release quarantined files")
    quarantine_sub = quarantine.add_subparsers(
        dest="quarantine_command", required=True
    )
    q_list = quarantine_sub.add_parser("list", help="List quarantined items")
    q_list.set_defaults(func=cmd_quarantine_list)
    release = quarantine_sub.add_parser("release", help="Release after authorization")
    release.add_argument("item_id")
    release.set_defaults(func=cmd_quarantine_release)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except ConfigError as exc:
        return _fail(f"configuration: {exc}")
    except SecurityClientError as exc:
        return _fail(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
