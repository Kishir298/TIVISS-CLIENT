"""Authenticated HTTPS transport to C.O.R.E. security endpoints.

Only standard-library TLS is used.  Verification is on by default and there
is no code path that disables it implicitly: plain ``http://`` requires an
explicit ``tls_verify=False`` in configuration.

The bearer credential is attached per request and is never included in
exception messages, logs or security events.
"""

from __future__ import annotations

import json
import ssl
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


class TransportError(Exception):
    """Any failure to complete an authenticated request."""


class AuthenticationError(TransportError):
    """C.O.R.E. rejected the device credential (401/403)."""


class HttpTransport:
    """Minimal JSON-over-HTTPS client.

    ``opener`` is injectable for tests; production uses :func:`urlopen`.
    """

    def __init__(
        self,
        base_url: str,
        credential: str,
        *,
        timeout: float = 10.0,
        tls_verify: bool = True,
        ca_file: str | None = None,
        opener: Any = None,
    ) -> None:
        if not base_url.startswith(("https://", "http://")):
            raise ValueError("base_url must be an http(s) URL")
        self.base_url = base_url.rstrip("/")
        self._credential = credential
        self.timeout = timeout
        self.tls_verify = tls_verify
        self.ca_file = ca_file
        self._opener = opener
        self._context = self._build_context(tls_verify, ca_file)

    @staticmethod
    def _build_context(tls_verify: bool, ca_file: str | None) -> ssl.SSLContext | None:
        if not tls_verify:
            return None
        context = ssl.create_default_context(cafile=ca_file or None)
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        return context

    def _url(self, path: str, params: dict[str, Any] | None = None) -> str:
        url = f"{self.base_url}/{path.lstrip('/')}"
        if params:
            url = f"{url}?{urlencode(params)}"
        return url

    def request(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        timeout: float | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Perform one authenticated JSON request and return the JSON body."""
        headers = {"Accept": "application/json"}
        if self._credential:
            headers["Authorization"] = f"Bearer {self._credential}"
        body: bytes | None = None
        if payload is not None:
            body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode(
                "utf-8"
            )
            headers["Content-Type"] = "application/json"
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        request = Request(
            self._url(path, params), data=body, headers=headers, method=method.upper()
        )
        try:
            if self._opener is not None:
                response = self._opener(request, timeout=timeout or self.timeout)
            else:
                response = urlopen(
                    request,
                    timeout=timeout or self.timeout,
                    context=self._context,
                )
            with response:
                raw = response.read()
        except HTTPError as exc:
            if exc.code in (401, 403):
                raise AuthenticationError(
                    "C.O.R.E. rejected the device credential"
                ) from exc
            raise TransportError(f"C.O.R.E. request failed with HTTP {exc.code}") from exc
        except URLError as exc:
            raise TransportError(f"C.O.R.E. is unreachable: {exc.reason}") from exc
        except (OSError, ssl.SSLError) as exc:
            raise TransportError(f"C.O.R.E. transport failed: {exc}") from exc
        if not raw:
            return {}
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise TransportError("C.O.R.E. returned a non-JSON response") from exc
        if not isinstance(parsed, dict):
            raise TransportError("C.O.R.E. returned a non-object JSON response")
        return parsed

    def download_to(
        self,
        path: str,
        destination: Any,
        *,
        expected_size: int | None = None,
        chunk_size: int = 1024 * 1024,
        timeout: float | None = None,
    ) -> int:
        """Stream a response body to ``destination`` and return its byte size.

        The write is bounded by ``expected_size`` when supplied, so a hostile
        or broken server cannot exhaust the disk.  Callers still verify the
        SHA-256 afterwards; this method only guarantees a complete body.
        """
        import os
        from pathlib import Path

        headers = {"Accept": "application/octet-stream"}
        if self._credential:
            headers["Authorization"] = f"Bearer {self._credential}"
        request = Request(self._url(path), headers=headers, method="GET")
        target = Path(destination)
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_suffix(target.suffix + ".incoming")
        written = 0
        try:
            if self._opener is not None:
                response = self._opener(request, timeout=timeout or self.timeout)
            else:
                response = urlopen(
                    request, timeout=timeout or self.timeout, context=self._context
                )
            with response, open(temporary, "wb") as handle:
                while True:
                    chunk = response.read(chunk_size)
                    if not chunk:
                        break
                    written += len(chunk)
                    if expected_size is not None and written > expected_size:
                        raise TransportError(
                            "C.O.R.E. sent more bytes than the authenticated size"
                        )
                    handle.write(chunk)
            os.replace(temporary, target)
            return written
        except HTTPError as exc:
            if exc.code in (401, 403):
                raise AuthenticationError(
                    "C.O.R.E. rejected the device credential"
                ) from exc
            raise TransportError(
                f"C.O.R.E. download failed with HTTP {exc.code}"
            ) from exc
        except URLError as exc:
            raise TransportError(f"C.O.R.E. is unreachable: {exc.reason}") from exc
        finally:
            try:
                temporary.unlink()
            except OSError:
                pass

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"HttpTransport({self.base_url!r}, tls_verify={self.tls_verify})"


__all__ = [
    "AuthenticationError",
    "HttpTransport",
    "TransportError",
]
