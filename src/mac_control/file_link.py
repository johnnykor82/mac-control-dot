"""One-time signed HTTPS file links for external agents (SPEC-MACCONTROL-DOT-02).

Core feature module only: token store, path policy, TTL, audit, configuration
and binding helpers. Tool registration (phase 02) and the HTTP route
(phase 03) are wired elsewhere. The token store is in-memory: a restart
clears it and invalidates every outstanding link (single-process service).

Root equivalence: production exports MAC_CONTROL_DATA_ROOT=<install_root>/data
(scripts/install_mac_control.py:124), so ``data_root`` here IS
``<install_root>/data``; the audit directory ``data_root/audit`` and denylist
group 6 ``data_root`` therefore match the spec's ``<install_root>/data`` paths.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
import threading
import time
from datetime import datetime, timezone
from logging.handlers import TimedRotatingFileHandler
from pathlib import Path

from fastmcp.server.dependencies import get_access_token

from .remote_auth import load_config
from .runtime_paths import DATA_ROOT

# --- Constants (REQ-003/006/007) ---
TOKEN_BYTES = 16                      # 128 bits of randomness (REQ-003)
DEFAULT_TTL_S = 900
MIN_TTL_S = 60
MAX_TTL_S = 86400
AUTO_TTL_THRESHOLD_BYTES = 90_000_000  # ~86 MiB (REQ-006)
AUTO_TTL_DIVISOR = 100_000
RETENTION_GRACE_S = 300               # unused record kept this long after expiry (REQ-003)
MAX_ACTIVE_STREAMS = 2                # concurrent streams per binding_id (REQ-007)
DEFAULT_MAX_FILE_BYTES = 0            # 0 = no limit (REQ-007)
CONFIG_FILENAME = "file-link.json"    # optional data/file-link.json (REQ-007)
AUDIT_DIRNAME = "audit"
AUDIT_FILENAME = "file-link.jsonl"
_SHA_READ_CHUNK = 1 << 20


class FileLinkError(Exception):
    """Tool-visible failure with a stable code (audit ``outcome``/deny reason)."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def new_token() -> str:
    """128-bit URL-safe one-shot token (REQ-003)."""
    return secrets.token_urlsafe(TOKEN_BYTES)


# --- TTL (REQ-006) ---

def clamp_ttl(value: int) -> int:
    return max(MIN_TTL_S, min(MAX_TTL_S, int(value)))


def compute_ttl(ttl_s: int | None, size_bytes: int) -> int:
    """Explicit ttl_s wins; otherwise auto-scale for very large files."""
    if ttl_s is not None:
        return clamp_ttl(ttl_s)
    if size_bytes > AUTO_TTL_THRESHOLD_BYTES:
        return clamp_ttl(size_bytes // AUTO_TTL_DIVISOR)
    return DEFAULT_TTL_S


# --- Token store (REQ-003) ---

class TokenStore:
    """In-memory single-use token store; a new instance is empty (restart).

    Retention: an unused record is kept until ``expires_at + RETENTION_GRACE_S``
    (so 410 stays distinguishable from 404); a used record is kept only until
    ``expires_at``. After purge, any lookup yields "missing" (404 semantics).
    Cleanup is lazy, on every store operation.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._records: dict[str, dict] = {}

    def add(self, token: str, record: dict) -> None:
        now = time.time()
        with self._lock:
            self._cleanup(now)
            if token in self._records:
                raise FileLinkError("token_collision", "Generated token already exists")
            entry = dict(record)
            entry["used"] = False
            entry["consumed_at"] = None
            self._records[token] = entry

    def consume(self, token, now: float | None = None):
        """Atomic lookup+consume, before any bytes are served (REQ-002/§8).

        Returns ``(status, record)``: ``"ok"`` (record now marked used),
        ``"expired"`` (past expires_at, within retention grace -> HTTP 410)
        or ``"missing"`` (unknown/consumed/purged -> HTTP 404 semantics).
        """
        if not isinstance(token, str) or not token:
            return "missing", None
        now = time.time() if now is None else now
        with self._lock:
            self._cleanup(now)
            entry = self._records.get(token)
            if entry is None or entry["used"]:
                return "missing", None
            if now > entry["expires_at"]:
                return "expired", dict(entry)
            entry["used"] = True
            entry["consumed_at"] = now
            return "ok", dict(entry)

    def _cleanup(self, now: float) -> None:
        for token in list(self._records):
            entry = self._records[token]
            if entry["used"]:
                if now > entry["expires_at"]:
                    del self._records[token]
            elif now > entry["expires_at"] + RETENTION_GRACE_S:
                del self._records[token]


class StreamLimiter:
    """At most ``max_active`` concurrent streams per binding_id (REQ-007)."""

    def __init__(self, max_active: int = MAX_ACTIVE_STREAMS):
        self._lock = threading.Lock()
        self._max = max_active
        self._active: dict[str, int] = {}

    def acquire(self, binding_id: str) -> bool:
        with self._lock:
            count = self._active.get(binding_id, 0)
            if count >= self._max:
                return False
            self._active[binding_id] = count + 1
            return True

    def release(self, binding_id: str) -> None:
        with self._lock:
            count = self._active.get(binding_id, 0)
            if count <= 1:
                self._active.pop(binding_id, None)
            else:
                self._active[binding_id] = count - 1


# --- Path policy (REQ-005) ---

def _folded(path: Path) -> Path:
    # APFS is case-insensitive: denylist matching folds case (REQ-005 step 4).
    return Path(str(path).casefold())


class PathPolicy:
    """Any absolute path minus a minimal denylist, symlink-safe.

    Order per REQ-005: expanduser -> absolute required -> resolve() ->
    denylist on the canonical resolved path (component boundary via
    ``is_relative_to``, casefolded) -> regular file only -> existence last.
    """

    def __init__(self, *, workspace_root, data_root, home=None):
        self.workspace_root = Path(workspace_root)
        self.data_root = Path(data_root)
        home = (Path.home() if home is None else Path(home)).resolve(strict=False)
        workspace = self.workspace_root.resolve(strict=False)
        data = self.data_root.resolve(strict=False)
        app_support = home / "Library" / "Application Support"
        self._deny_dirs = [
            _folded(entry.resolve(strict=False))
            for entry in (
                workspace / "secrets",                              # group 1
                home / ".ssh", home / ".gnupg",                     # group 2
                home / "Library" / "Keychains",                     # group 3
                app_support / "Google" / "Chrome",                  # group 4
                app_support / "Chromium",
                app_support / "BraveSoftware",
                app_support / "Mozilla",
                home / "Library" / "Cookies",
                app_support / "com.apple.Safari",
                data,                                               # group 6
            )
        ]
        self._deny_files = [
            _folded(entry.resolve(strict=False))
            for entry in (Path("/etc/master.passwd"), Path("/etc/shadow"))  # group 5
        ]

    def is_denied(self, resolved: Path) -> bool:
        folded = _folded(resolved)
        if folded in self._deny_files:
            return True
        return any(folded.is_relative_to(entry) for entry in self._deny_dirs)

    def validate(self, raw) -> Path:
        if not isinstance(raw, str):
            raise FileLinkError("invalid_path", "Path must be a string")
        path = Path(raw).expanduser()
        if not path.is_absolute():
            raise FileLinkError("relative_path", "Path must be absolute")
        resolved = path.resolve(strict=False)
        if self.is_denied(resolved):
            raise FileLinkError("denied_path", "Path is inside the protected denylist")
        if not resolved.exists():
            raise FileLinkError("path_missing", "Path does not exist")
        if not resolved.is_file():
            raise FileLinkError("not_regular_file", "Path is not a regular file")
        return resolved


# --- Audit (REQ-004) ---

class _AuditFileHandler(TimedRotatingFileHandler):
    """Daily rotation, backupCount=7; every (re)open forces 0600, including
    the fresh file created after a rollover (restart/rotation inherit 0600)."""

    def _open(self):
        stream = super()._open()
        os.chmod(self.baseFilename, 0o600)
        return stream


class FileLinkAuditor:
    """Append-only JSONL audit ``<data_root>/audit/file-link.jsonl``.

    Issue path is fail-closed (``record(..., strict=True)`` propagates write
    errors so no token is issued); everything else is fail-open, following the
    AuditMiddleware precedent (audit_middleware.py:258-269).
    """

    EVENTS = ("issue", "fetch_ok", "fetch_fail", "deny",
              "unknown_token", "expired", "limit")

    def __init__(self, audit_dir):
        self.audit_dir = Path(audit_dir)
        self._logger: logging.Logger | None = None
        self._handler: _AuditFileHandler | None = None

    def ensure(self) -> None:
        """Create the 0700 audit directory and open the 0600 log on first use."""
        if self._logger is not None:
            return
        path = self.audit_dir
        if path.is_symlink():
            raise RuntimeError("Refusing symlink audit directory")
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.stat().st_mode & 0o077:
            raise PermissionError("Audit directory must be owner-only (0700)")
        if hasattr(os, "getuid") and path.stat().st_uid != os.getuid():
            raise PermissionError("Audit directory not owned by current user")
        output = path / AUDIT_FILENAME
        if output.is_symlink():
            raise RuntimeError("Refusing symlink audit log")
        logger = logging.getLogger(f"mac_control.file_link_audit.{id(self)}")
        logger.setLevel(logging.INFO)
        logger.propagate = False
        handler = _AuditFileHandler(
            output, when="midnight", interval=1, backupCount=7,
            utc=True, encoding="utf-8",
        )
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
        self._logger = logger
        self._handler = handler

    def record(self, event: str, *, strict: bool = False,
               binding_id: str | None = None, token_prefix8: str | None = None,
               path: str | None = None, realpath: str | None = None,
               size_bytes: int | None = None, sha256: str | None = None,
               outcome: str | None = None) -> None:
        if event not in self.EVENTS:
            raise ValueError(f"Unknown file_link audit event: {event}")
        payload = {"ts": datetime.now(timezone.utc).isoformat(), "event": event}
        for key, value in (
            ("binding_id", binding_id), ("token_prefix8", token_prefix8),
            ("path", path), ("realpath", realpath), ("size_bytes", size_bytes),
            ("sha256", sha256), ("outcome", outcome),
        ):
            if value is not None:
                payload[key] = value
        line = json.dumps(payload, ensure_ascii=False)
        try:
            self.ensure()
            self._logger.info(line)
        except (OSError, RuntimeError):
            if strict:
                raise

    def close(self) -> None:
        """Close the handler (models process exit; a new instance reopens)."""
        if self._handler is not None:
            self._logger.removeHandler(self._handler)
            self._handler.close()
            self._logger = None
            self._handler = None


# --- Configuration (REQ-007) ---

def load_file_link_config(data_root) -> dict:
    """Read the optional ``data/file-link.json``; missing file = defaults.

    Invalid content raises ``FileLinkError("invalid_config")`` so callers can
    audit a fail-closed ``deny`` instead of catching a bare ``ValueError``.
    """
    path = Path(data_root) / CONFIG_FILENAME
    if not path.exists():
        return {"max_file_bytes": DEFAULT_MAX_FILE_BYTES}
    if path.is_symlink():
        raise PermissionError("file-link config must be a regular file")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or not set(doc) <= {"max_file_bytes"}:
            raise ValueError("Invalid file-link configuration")
        value = doc.get("max_file_bytes", DEFAULT_MAX_FILE_BYTES)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError("max_file_bytes must be a non-negative integer")
    except ValueError as exc:
        raise FileLinkError("invalid_config", str(exc)) from exc
    return {"max_file_bytes": value}


# --- Binding (REQ-003) ---

def binding_id_from_token(token) -> str:
    """binding_id = claims["local_grant"], fallback client_id (REQ-003).

    The grant id is stable across token refresh, so the binding survives it.
    """
    claims = getattr(token, "claims", None)
    if isinstance(claims, dict):
        grant = claims.get("local_grant")
        if isinstance(grant, str) and grant:
            return grant
    client_id = getattr(token, "client_id", None)
    if isinstance(client_id, str) and client_id:
        return client_id
    raise FileLinkError("binding_unavailable",
                        "Authenticated token carries no binding identity")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(_SHA_READ_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


# --- Service (issue/consume orchestration used by phases 02/03) ---

class FileLinkService:
    def __init__(self, *, data_root=None, workspace_root=None, home=None,
                 store=None, auditor=None, limiter=None):
        self.data_root = Path(data_root) if data_root is not None else DATA_ROOT
        self._workspace_root = workspace_root
        self._home = home
        self.store = store if store is not None else TokenStore()
        self.auditor = auditor if auditor is not None else \
            FileLinkAuditor(self.data_root / AUDIT_DIRNAME)
        self.limiter = limiter if limiter is not None else StreamLimiter()
        self._policy: PathPolicy | None = None

    @property
    def policy(self) -> PathPolicy:
        if self._policy is None:
            workspace_root = self._workspace_root
            if workspace_root is None:
                from .workspace_config import workspace_root as resolve_root
                workspace_root = resolve_root(self.data_root)
            self._policy = PathPolicy(workspace_root=workspace_root,
                                      data_root=self.data_root, home=self._home)
        return self._policy

    def issue(self, raw_path, *, binding_id: str,
              ttl_s: int | None = None, with_sha: bool = True) -> dict:
        """Validate, hash, audit (fail-closed) and store a one-shot token."""
        if not isinstance(binding_id, str) or not binding_id:
            raise FileLinkError("binding_unavailable", "binding_id is required")
        try:
            resolved = self.policy.validate(raw_path)
        except FileLinkError as exc:
            self.auditor.record("deny", binding_id=binding_id,
                                path=str(raw_path), outcome=exc.code)
            raise
        size_bytes = resolved.stat().st_size
        try:
            max_bytes = load_file_link_config(self.data_root)["max_file_bytes"]
        except FileLinkError as exc:
            # Fail-closed config denial, symmetric with the other issue denies.
            self.auditor.record("deny", binding_id=binding_id,
                                path=str(raw_path), realpath=str(resolved),
                                outcome=exc.code)
            raise
        if max_bytes > 0 and size_bytes > max_bytes:
            self.auditor.record("deny", binding_id=binding_id, path=str(raw_path),
                                realpath=str(resolved), size_bytes=size_bytes,
                                outcome="file_too_large")
            raise FileLinkError("file_too_large",
                                f"File exceeds max_file_bytes ({max_bytes})")
        sha256 = _sha256(resolved) if with_sha else None
        ttl = compute_ttl(ttl_s, size_bytes)
        issued_at = time.time()
        token = new_token()
        record = {"path": str(raw_path), "realpath": str(resolved),
                  "size_bytes": size_bytes, "sha256": sha256,
                  "binding_id": binding_id, "issued_at": issued_at,
                  "expires_at": issued_at + ttl}
        # Fail-closed: the audit must accept the issue event before the token
        # exists in the store (REQ-004 / CON-005).
        self.auditor.record("issue", strict=True, binding_id=binding_id,
                            token_prefix8=token[:8], path=record["path"],
                            realpath=record["realpath"], size_bytes=size_bytes,
                            sha256=sha256, outcome="issued")
        self.store.add(token, record)
        return {"token": token, "token_prefix8": token[:8],
                "path": record["path"], "realpath": record["realpath"],
                "size_bytes": size_bytes, "sha256": sha256,
                "binding_id": binding_id, "ttl_s": ttl,
                "issued_at": issued_at, "expires_at": record["expires_at"],
                "expires_at_iso": datetime.fromtimestamp(
                    record["expires_at"], timezone.utc).isoformat()}

    def consume(self, token, now: float | None = None):
        """Store lookup+consume with audit events for expired/unknown tokens.

        Fetch-time revalidation (realpath/denylist) and stream events
        (fetch_ok/fetch_fail/limit) belong to the route phase (REQ-002/007).
        """
        status, record = self.store.consume(token, now)
        prefix = token[:8] if isinstance(token, str) and token else None
        if status == "expired":
            self.auditor.record("expired", token_prefix8=prefix,
                                path=record["path"], realpath=record["realpath"],
                                outcome="410")
        elif status == "missing":
            # unknown_token: no binding_id, only token_prefix8 (REQ-004).
            self.auditor.record("unknown_token", token_prefix8=prefix,
                                outcome="404")
        return status, record


# --- Tool registration (phase 02, REQ-001; owner decision: variant A) ---

_service: FileLinkService | None = None


def _get_service() -> FileLinkService:
    """Process-wide singleton: the token store must survive across calls."""
    global _service
    if _service is None:
        _service = FileLinkService()
    return _service


def _auth_gate() -> tuple[str, str]:
    """Return ``(binding_id, public_url)`` or raise ``FileLinkError``.

    Handler-level stdio gate (spec rev.3): a call without an authenticated
    context never receives a link. ``public_url`` comes from ``load_config()``
    (remote_auth.py), the same source as ``auth.base_url``.
    """
    try:
        token = get_access_token()
    except Exception:
        token = None
    if token is None:
        raise FileLinkError(
            "auth_unavailable",
            "file_link requires an authenticated remote session; no link issued")
    binding_id = binding_id_from_token(token)
    try:
        public_url = load_config()["public_url"].rstrip("/")
    except Exception:
        raise FileLinkError(
            "auth_unavailable",
            "Remote OAuth config with public_url is unavailable; no link issued")
    return binding_id, public_url


def register(mcp) -> None:
    """Register ``file_link`` unconditionally; the handler gates stdio calls."""

    @mcp.tool(name="file_link", annotations={
        "readOnlyHint": False, "destructiveHint": False,
        "idempotentHint": False, "openWorldHint": True})
    def file_link(path: str, ttl_s: int | None = None, with_sha: bool = True) -> dict:
        """Issue a one-time HTTPS download link for one local file.

        Returns url ({public_url}/files/<token>), expires_at (ISO UTC),
        size_bytes, sha256 (issue-time snapshot; null when with_sha=false)
        and token_prefix8 for audit correlation. The token is single-use:
        the first fetch consumes it, later fetches get 404. Only the
        authenticated remote service issues links; stdio calls are refused.
        """
        binding_id, public_url = _auth_gate()
        issued = _get_service().issue(path, binding_id=binding_id,
                                      ttl_s=ttl_s, with_sha=with_sha)
        return {"url": public_url + "/files/" + issued["token"],
                "expires_at": issued["expires_at_iso"],
                "size_bytes": issued["size_bytes"],
                "sha256": issued["sha256"],
                "token_prefix8": issued["token_prefix8"]}