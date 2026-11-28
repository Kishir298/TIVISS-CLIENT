# T.I.V.I.S.S. — client library

**T.I.V.I.S.S.** is the **security subsystem** of the **R.I.S.A.R.M.S.**
ecosystem. This repository is the **device-side security client** used by
RISARMS-ui and device agents. It does not host an AI agent or a model.

| Piece | Repository |
| --- | --- |
| Security host: policy engine, capability tokens, local PDP | `Kishir298/TIVISS-HOST` |
| Device security client (this repository) | `Kishir298/TIVISS-CLIENT` |

## Status

**v0.2.0 — IMPLEMENTED device security client.**

The package now implements the device half of the security contract:

- **Authenticated transport** to C.O.R.E. over HTTPS (stdlib TLS, verification
  on by default; plain HTTP requires an explicit opt-out). The device
  credential is never logged or included in exception messages.
- **Versioned policy retrieval and caching** (`schema_version: 1`), including
  revocation handling. Policy evaluation is deny-wins and **fails closed**: a
  missing, expired or malformed policy is a denial, never an implicit allow.
  An explicitly supplied embedded policy is the only offline source.
- **Bounded, durable offline security-event queue** (SQLite). Events are
  stored before any network attempt, retried, dead-lettered after repeated
  rejection, and idempotent by stable `event_id`. Queue overflow is reported,
  not hidden. Credential-like detail keys are redacted before storage.
- **Verified transfers**: authenticated size + SHA-256 metadata, staged
  `.part` files, incomplete-download discovery, and rejection/removal of
  mismatched bytes before anything reaches the download directory.
- **Optional malware scanning** with four distinct outcomes — `CLEAN`,
  `DETECTED`, `ERROR`, `NOT_SCANNED`. An unavailable scanner is never
  reported as clean. ClamAV (clamd INSTREAM) is the optional real backend.
- **Quarantine with authorized release**: quarantined payloads live in an
  isolated directory with metadata; release requires an explicit policy
  authorization decision and re-verifies the payload hash.

Not implemented here: distributed encryption, end-to-end guarantees, or any
claim that a compromised server cannot affect a device. Transport encryption
(TLS), integrity checking (SHA-256) and at-rest controls are separate
properties and are described separately.

## Install

```bash
python -m pip install -e ".[test]"
```

Requires Python 3.10 or newer. The package has no runtime dependencies.

## Usage

```bash
tiviss-client version
tiviss-client doctor                     # environment checks (exit 1 on failure)
tiviss-client policy refresh             # fetch + cache the C.O.R.E. policy
tiviss-client policy show                # inspect the cached policy (offline)
tiviss-client events list                # pending offline security events
tiviss-client events flush               # deliver to C.O.R.E. (idempotent)
tiviss-client transfer fetch ARTIFACT    # verify + scan + quarantine on failure
tiviss-client quarantine list
tiviss-client quarantine release ITEM     # requires policy authorization
```

Configuration (environment, or `client.json` in the state directory):

| Variable | Meaning |
| --- | --- |
| `TIVISS_CORE_URL` | C.O.R.E. base URL (default `https://127.0.0.1:8443`) |
| `TIVISS_DEVICE_ID` | Registered device identifier |
| `TIVISS_DEVICE_CREDENTIAL` | Device credential (or use `TIVISS_CREDENTIAL_FILE`) |
| `TIVISS_STATE_DIR` | Local state directory (default `~/.tiviss`) |
| `TIVISS_TLS_VERIFY` | `0` only for an explicitly untrusted test endpoint |
| `TIVISS_CA_FILE` | Optional CA bundle for a private CA |

## Security notes

- Authorization checks fail closed when the policy service is unavailable.
- Unavailable scanning is `ERROR`/`NOT_SCANNED`, never `CLEAN`.
- Quarantine release is an explicit, authorized, audited action.
- No secret is written to events, logs or CLI output.

## Development

```bash
ruff check --select E9,F,I tiviss_client tests
python -m pytest -q
```

CI runs the lint gate, the suite and a CLI smoke test on every push to
`main`, `feat/**` and `fix/**`, and on pull requests to `main`.

## License

MIT — see [LICENSE](LICENSE).
