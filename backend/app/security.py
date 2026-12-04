"""API authentication and authorisation: named, scoped bearer tokens.

This is bearer-token authentication. It is not JWT, OAuth or a user database:
a token is an opaque random string, and the server holds only its SHA-256
digest (or, for ``XPRISK_API_TOKEN``, the environment variable itself).

Credentials
-----------
* ``XPRISK_API_TOKEN``: one token with every scope, named ``env``. Changing it
  needs a restart.
* ``XPRISK_API_TOKENS_FILE``: a JSON file of named tokens, each with scopes and
  an optional expiry, stored as SHA-256 digests (never in plain text)::

      {"tokens": [
        {"name": "dashboard", "sha256": "<64 hex>", "scopes": ["read"],
         "expires_at": "2027-06-30T00:00:00Z"},
        {"name": "ci", "sha256": "<64 hex>", "scopes": ["read", "write"]}
      ]}

  The file is re-read whenever it changes, so tokens are added, rotated
  (add the new one, move clients, remove the old one) and revoked without a
  restart. ``python -m backend.app.security new-token --name NAME --scope read``
  prints a new token once, with the entry to add.

Either source, or both, may be configured.

Startup (fail closed)
---------------------
Only ``APP_ENV`` in :data:`UNAUTHENTICATED_ENVIRONMENTS` (development, test and
their usual aliases) may run with no credential, unauthenticated, with a
warning. Every other value, ``production``, ``staging`` or a typo, refuses to
start (:class:`ApiTokenRequired`). A token file that is missing or invalid
always refuses to start (:class:`ApiAuthConfigError`). If it later becomes
unreadable or invalid, its tokens stop working until it is fixed; the previous
set is not kept, so a botched edit can never keep a revoked token alive.

Per request
-----------
Every endpoint except ``GET /health`` requires ``Authorization: Bearer <token>``.

* ``401`` (``WWW-Authenticate: Bearer``) for a missing, malformed, unknown or
  expired token, always with the same body, so a caller cannot tell which.
* ``403`` when the token is valid but lacks the scope: ``read`` for ``GET``,
  ``write`` for ``POST``.
* ``429`` (``Retry-After``) once a client has failed authentication
  ``XPRISK_AUTH_MAX_FAILURES`` times within ``XPRISK_AUTH_FAILURE_WINDOW_SECONDS``.
  Until the window passes, that client is refused before any token is checked,
  so guessing cannot continue. The count is per client address and per process.

The supplied token is hashed with SHA-256 and compared with every configured
digest using :func:`hmac.compare_digest`, without stopping at a match, so
timing reveals neither which token matched nor how much of a guess was right.

Audit
-----
The ``xprisk.audit`` logger records every decision: the token's *name*, method,
path (no query string) and client address, and for a refusal the reason
(``missing``, ``unknown``, ``expired``, ``scope``, ``rate-limited``). A token's
value is never logged, echoed or put in the OpenAPI schema.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import logging
import math
import re
import secrets
import sys
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from backend.app.config import AppSettings

__all__ = [
    "API_TOKEN_ENV",
    "API_TOKENS_FILE_ENV",
    "AUTHENTICATED_NOTICE",
    "SCOPES",
    "UNAUTHENTICATED_ENVIRONMENTS",
    "UNAUTHENTICATED_NOTICE",
    "ApiAuthConfigError",
    "ApiTokenRequired",
    "Authenticator",
    "Credential",
    "FailureLimiter",
    "build_authenticator",
    "load_token_file",
    "may_run_unauthenticated",
    "require_api_token",
    "token_digest",
]

API_TOKEN_ENV = "XPRISK_API_TOKEN"
API_TOKENS_FILE_ENV = "XPRISK_API_TOKENS_FILE"

#: The only ``APP_ENV`` values allowed to run without a credential.
UNAUTHENTICATED_ENVIRONMENTS = frozenset({"development", "dev", "local", "test", "testing"})

#: ``read``: every GET endpoint. ``write``: POST /scan and POST /risk/evaluate.
SCOPES = frozenset({"read", "write"})

UNAUTHENTICATED_NOTICE = (
    "This API has no authentication or authorisation: neither XPRISK_API_TOKEN nor "
    "XPRISK_API_TOKENS_FILE is set. Run it only on a trusted network. Only APP_ENV "
    "development or test may run like this; any other APP_ENV refuses to start."
)

AUTHENTICATED_NOTICE = (
    "Every endpoint except GET /health requires 'Authorization: Bearer <token>'. "
    "GET endpoints need the 'read' scope and POST endpoints the 'write' scope. "
    "A missing, unknown or expired token is a 401, a token without the scope a 403, "
    "and repeated failures from one client a 429."
)

_UNAUTHORISED = "missing or invalid API token"
_NAME = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")

audit = logging.getLogger("xprisk.audit")
logger = logging.getLogger(__name__)

# auto_error=False: a missing header reaches require_api_token as None, so it is
# refused like any other bad token (401), not with FastAPI's own 403.
_bearer = HTTPBearer(auto_error=False, description="An XPRisk API token")


class ApiAuthConfigError(RuntimeError):
    """The authentication configuration is unusable; the application must not start."""


class ApiTokenRequired(ApiAuthConfigError):
    """No credential is configured and ``APP_ENV`` does not allow running without one."""


def token_digest(token: str | bytes) -> bytes:
    raw = token.encode("utf-8") if isinstance(token, str) else token
    return hashlib.sha256(raw).digest()


def may_run_unauthenticated(settings: AppSettings) -> bool:
    return settings.app_env.strip().lower() in UNAUTHENTICATED_ENVIRONMENTS


@dataclass(frozen=True)
class Credential:
    name: str
    digest: bytes
    scopes: frozenset[str]
    expires_at: datetime | None = None

    def expired(self, now: datetime) -> bool:
        return self.expires_at is not None and now >= self.expires_at

    def __repr__(self) -> str:  # never show the digest
        return f"Credential(name={self.name!r}, scopes={sorted(self.scopes)}, expires_at={self.expires_at})"


def _parse_expiry(value: Any, name: str) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ApiAuthConfigError(f"token {name!r}: expires_at must be an ISO 8601 string or null")
    try:
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ApiAuthConfigError(f"token {name!r}: expires_at {value!r} is not ISO 8601") from exc
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def load_token_file(path: Path) -> tuple[Credential, ...]:
    """Parse and validate a token file; raises :class:`ApiAuthConfigError`."""

    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ApiAuthConfigError(f"{API_TOKENS_FILE_ENV}: {path} does not exist") from exc
    except (OSError, ValueError) as exc:
        raise ApiAuthConfigError(f"{API_TOKENS_FILE_ENV}: {path} is not readable JSON ({exc.__class__.__name__})") from exc
    if not isinstance(document, dict) or set(document) != {"tokens"} or not isinstance(document["tokens"], list):
        raise ApiAuthConfigError(f'{API_TOKENS_FILE_ENV}: expected {{"tokens": [...]}}')
    credentials: list[Credential] = []
    seen_names: set[str] = set()
    seen_digests: set[str] = set()
    for index, entry in enumerate(document["tokens"]):
        where = f"tokens[{index}]"
        if not isinstance(entry, dict):
            raise ApiAuthConfigError(f"{where}: must be an object")
        if "token" in entry:
            raise ApiAuthConfigError(f"{where}: plain-text tokens are refused; store its sha256 instead")
        unknown = set(entry) - {"name", "sha256", "scopes", "expires_at"}
        if unknown:
            raise ApiAuthConfigError(f"{where}: unknown keys {sorted(unknown)}")
        name = entry.get("name")
        if not isinstance(name, str) or not _NAME.match(name):
            raise ApiAuthConfigError(f"{where}: name must be 1-64 characters of A-Z a-z 0-9 . _ -")
        if name in seen_names or name == "env":
            raise ApiAuthConfigError(f"{where}: name {name!r} is used twice or reserved")
        digest = entry.get("sha256")
        if not isinstance(digest, str) or not _HEX64.match(digest):
            raise ApiAuthConfigError(f"token {name!r}: sha256 must be 64 lower-case hex characters")
        if digest in seen_digests:
            raise ApiAuthConfigError(f"token {name!r}: the same token is listed twice")
        scopes = entry.get("scopes")
        if not isinstance(scopes, list) or not scopes or not set(scopes) <= SCOPES:
            raise ApiAuthConfigError(f"token {name!r}: scopes must be a non-empty list drawn from {sorted(SCOPES)}")
        credentials.append(Credential(name, bytes.fromhex(digest), frozenset(scopes),
                                      _parse_expiry(entry.get("expires_at"), name)))
        seen_names.add(name)
        seen_digests.add(digest)
    return tuple(credentials)


class FailureLimiter:
    """Counts failed authentications per client in a sliding window."""

    def __init__(self, max_failures: int, window_seconds: float, *, clock: Callable[[], float] = time.monotonic,
                 max_clients: int = 10_000) -> None:
        self.max_failures = max_failures
        self.window = float(window_seconds)
        self._clock = clock
        self._max_clients = max_clients
        self._failures: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def _recent(self, client: str, now: float) -> deque[float]:
        times = self._failures.get(client)
        if times is None:
            return deque()
        while times and now - times[0] >= self.window:
            times.popleft()
        if not times:
            del self._failures[client]
        return times

    def retry_after(self, client: str) -> int | None:
        """Seconds until ``client`` may try again, or ``None`` if it is not blocked."""

        with self._lock:
            now = self._clock()
            times = self._recent(client, now)
            if len(times) < self.max_failures:
                return None
            return max(1, math.ceil(times[0] + self.window - now))

    def record_failure(self, client: str) -> None:
        with self._lock:
            now = self._clock()
            times = self._recent(client, now)
            if client not in self._failures:
                if len(self._failures) >= self._max_clients:
                    self._failures.popitem(last=False)  # bounded memory: forget the oldest client
                self._failures[client] = times
            self._failures.move_to_end(client)
            times.append(now)

    def reset(self, client: str) -> None:
        with self._lock:
            self._failures.pop(client, None)


class Authenticator:
    """Holds the configured credentials and decides each request."""

    def __init__(self, *, env_token: str | None, token_file: Path | None, limiter: FailureLimiter,
                 now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> None:
        self._env = (Credential("env", token_digest(env_token), SCOPES),) if env_token else ()
        self._path = Path(token_file) if token_file else None
        self._now = now
        self.limiter = limiter
        self._lock = threading.Lock()
        self._signature: tuple[int, int] | None = None
        self._from_file: tuple[Credential, ...] = ()
        if self._path is not None:
            # At startup an unusable file is fatal (ApiAuthConfigError propagates).
            self._from_file = load_token_file(self._path)
            self._signature = self._stat()

    def _stat(self) -> tuple[int, int] | None:
        try:
            st = self._path.stat()  # type: ignore[union-attr]
        except OSError:
            return None
        return (st.st_mtime_ns, st.st_size)

    def credentials(self) -> tuple[Credential, ...]:
        if self._path is not None:
            signature = self._stat()
            if signature != self._signature:
                with self._lock:
                    if signature != self._signature:
                        try:
                            self._from_file = load_token_file(self._path)
                            logger.info("reloaded %s: %d token(s)", API_TOKENS_FILE_ENV, len(self._from_file))
                        except ApiAuthConfigError as exc:
                            # Fail closed: drop the file's tokens rather than keep a possibly revoked set.
                            self._from_file = ()
                            logger.error("%s; its tokens are disabled until it is fixed", exc)
                        self._signature = signature
        return self._env + self._from_file

    def match(self, supplied: str | None) -> Credential | None:
        """The credential ``supplied`` belongs to, compared in constant time against all of them."""

        digest = token_digest(supplied or "")
        found: Credential | None = None
        for credential in self.credentials():
            if hmac.compare_digest(digest, credential.digest) and found is None:
                found = credential
        return found if supplied else None

    def now(self) -> datetime:
        return self._now()


def build_authenticator(settings: AppSettings) -> Authenticator | None:
    """``None`` means unauthenticated, which only development and test may be."""

    env_token = settings.xprisk_api_token.get_secret_value() if settings.xprisk_api_token else None
    token_file = settings.xprisk_api_tokens_file
    if env_token is None and token_file is None:
        if may_run_unauthenticated(settings):
            return None
        raise ApiTokenRequired(
            f"APP_ENV={settings.app_env.strip()} requires {API_TOKEN_ENV} or {API_TOKENS_FILE_ENV}; "
            "refusing to start an unauthenticated API. Only APP_ENV development or test may run "
            "without one. Create a token with: python -m backend.app.security new-token --name NAME --scope read --scope write"
        )
    limiter = FailureLimiter(settings.xprisk_auth_max_failures, settings.xprisk_auth_failure_window_seconds)
    return Authenticator(env_token=env_token, token_file=token_file, limiter=limiter)


def _client(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def require_api_token(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> None:
    """Router dependency, installed only when credentials are configured."""

    auth: Authenticator | None = getattr(request.app.state, "authenticator", None)
    if auth is None:
        # create_app installs this dependency only together with credentials; reaching
        # here without them is a wiring bug, and an open door must not be the result.
        raise HTTPException(status_code=500, detail="authentication is misconfigured")

    client, method, path = _client(request), request.method, request.url.path
    wait = auth.limiter.retry_after(client)
    if wait is not None:
        audit.warning("auth refused reason=rate-limited client=%s method=%s path=%s", client, method, path)
        raise HTTPException(status_code=429, detail="too many failed authentication attempts; retry later",
                            headers={"Retry-After": str(wait)})

    supplied = credentials.credentials if credentials is not None else None
    credential = auth.match(supplied)
    reason = None
    if supplied is None:
        reason = "missing"
    elif credential is None:
        reason = "unknown"
    elif credential.expired(auth.now()):
        reason = "expired"
    if reason is not None:
        auth.limiter.record_failure(client)
        audit.warning("auth refused reason=%s principal=%s client=%s method=%s path=%s",
                      reason, credential.name if credential else "-", client, method, path)
        raise HTTPException(status_code=401, detail=_UNAUTHORISED, headers={"WWW-Authenticate": "Bearer"})

    assert credential is not None
    auth.limiter.reset(client)
    needed = "read" if method in ("GET", "HEAD") else "write"
    if needed not in credential.scopes:
        audit.warning("auth refused reason=scope principal=%s needed=%s client=%s method=%s path=%s",
                      credential.name, needed, client, method, path)
        raise HTTPException(status_code=403, detail=f"this token lacks the '{needed}' scope")
    request.state.principal = credential.name
    audit.info("auth ok principal=%s client=%s method=%s path=%s", credential.name, client, method, path)


# -- token administration ------------------------------------------------------------


def _new_token(args: argparse.Namespace) -> int:
    if not _NAME.match(args.name) or args.name == "env":
        raise SystemExit("name must be 1-64 characters of A-Z a-z 0-9 . _ - (and not 'env')")
    token = secrets.token_urlsafe(32)
    entry: dict[str, Any] = {"name": args.name, "sha256": token_digest(token).hex(), "scopes": sorted(set(args.scope))}
    if args.expires:
        entry["expires_at"] = _parse_expiry(args.expires, args.name).isoformat().replace("+00:00", "Z")
    print("Token (shown once; give it to the client, then discard this output):", file=sys.stderr)
    print(token)
    print(f'Add this entry to the "tokens" list in {API_TOKENS_FILE_ENV}:', file=sys.stderr)
    print(json.dumps(entry), file=sys.stderr)
    return 0


def _hash(args: argparse.Namespace) -> int:
    token = sys.stdin.readline().strip()
    if not token:
        raise SystemExit("read an empty token from stdin")
    print(token_digest(token).hex())
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m backend.app.security", description="XPRisk API token tools")
    sub = parser.add_subparsers(dest="command", required=True)
    new = sub.add_parser("new-token", help="generate a token and its token-file entry")
    new.add_argument("--name", required=True)
    new.add_argument("--scope", action="append", choices=sorted(SCOPES), required=True)
    new.add_argument("--expires", help="ISO 8601 expiry, e.g. 2027-06-30T00:00:00Z")
    new.set_defaults(func=_new_token)
    digest = sub.add_parser("hash", help="print the sha256 entry for a token read from stdin")
    digest.set_defaults(func=_hash)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
