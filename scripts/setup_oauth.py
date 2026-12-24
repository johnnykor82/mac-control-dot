"""Provider-neutral OAuth install checks; legacy GitHub stays unchanged."""
from __future__ import annotations
import json
import os
import ssl
import time
from pathlib import Path
import urllib.error
import urllib.request
from urllib.parse import urlsplit

try:
    from . import setup_github_oauth as github
except ImportError:
    import setup_github_oauth as github

public_origin = github.public_origin


def check(root: Path) -> dict:
    path = github.destination(root)
    if path.is_symlink() or not path.is_file():
        raise FileNotFoundError("OAuth configuration missing")
    metadata = path.stat()
    if metadata.st_uid != os.getuid() or metadata.st_mode & 0o077 or metadata.st_nlink != 1:
        raise PermissionError("OAuth configuration is unsafe")
    if metadata.st_size > 65536:
        raise ValueError("OAuth configuration too large")
    value = json.loads(path.read_text())
    if not isinstance(value, dict):
        raise ValueError("Invalid OAuth configuration")
    provider = value.get("provider", "github")
    if provider == "local":
        try:
            from .setup_local_oauth import check as local_check
        except ImportError:
            from setup_local_oauth import check as local_check
        return local_check(root)
    if provider != "github":
        raise ValueError("Unknown OAuth provider")
    result = github.check(root)
    return {**result, "provider": "github", "approved_owner_ids": result["allowed_github_ids"]}


def owner_identity(config):
    # Legacy test/older checks may contain only allowed_github_ids.
    return (config.get("provider", "github"),
            tuple(sorted(config.get("approved_owner_ids", config.get("allowed_github_ids", [])))),
            config.get("client_registration"), config.get("helper_sha256"))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _transport_reason(error: Exception) -> str:
    # Never return the exception text (it may contain a URL or proxy details).
    reason = getattr(error, "reason", error)
    if isinstance(reason, ssl.SSLCertVerificationError):
        return "tls_verification_failed"
    if isinstance(reason, ValueError):
        return "invalid_response"
    return "transport_unavailable"


def _transient(status, error) -> bool:
    return ((status in (502, 503, 504) and error == "http_error")
            or (status is None and error == "transport_unavailable"))


def probe(origin: str, *, timeout: float = 12) -> dict:
    """No credentials, redirect, or proxy; only exact discovery + 401.

    This checks the configured HTTPS URL from the installer host, which may
    resolve through MagicDNS. It is not proof of off-tailnet reachability.
    """
    origin = public_origin(origin)
    parsed = urlsplit(origin)
    prefix = parsed.path.rstrip("/")
    base = parsed._replace(path="", query="", fragment="").geturl()
    discovery = base.rstrip("/") + "/.well-known/oauth-authorization-server" + prefix
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    metadata_status = None
    metadata_error = None
    metadata_ok = False
    try:
        with opener.open(urllib.request.Request(discovery, headers={"Accept": "application/json"}),
                         timeout=timeout) as result:
            metadata_status = result.status
            content = result.read(65537)
        metadata = json.loads(content) if len(content) <= 65536 else {}
        metadata_ok = (metadata_status == 200 and isinstance(metadata, dict)
                       and str(metadata.get("issuer", "")).rstrip("/") == origin
                       and metadata.get("authorization_endpoint") == origin + "/authorize"
                       and metadata.get("token_endpoint") == origin + "/token")
        if not metadata_ok:
            metadata_error = "metadata_mismatch"
    except urllib.error.HTTPError as error:
        metadata_status = error.code
        metadata_error = "http_error"
        error.close()
    except (OSError, ValueError, urllib.error.URLError) as error:
        metadata_error = _transport_reason(error)
    request = urllib.request.Request(origin + "/mcp", method="POST",
        data=b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
        headers={"Content-Type": "application/json", "Accept": "application/json,text/event-stream"})
    mcp_error = None
    try:
        with opener.open(request, timeout=timeout) as result:
            status = result.status
            challenge = bool(result.headers.get("WWW-Authenticate"))
    except urllib.error.HTTPError as error:
        status = error.code
        challenge = bool(error.headers.get("WWW-Authenticate"))
        mcp_error = "http_error"
        error.close()
    except (OSError, ValueError, urllib.error.URLError) as error:
        status, challenge = None, False
        mcp_error = _transport_reason(error)
    mcp_ok = status == 401 and challenge
    ok = metadata_ok and mcp_ok
    if not mcp_ok and mcp_error is None:
        mcp_error = "anonymous_auth_challenge_missing"
    retryable = (not ok and
                 (metadata_ok or _transient(metadata_status, metadata_error)) and
                 (mcp_ok or _transient(status, mcp_error)))
    return {"status": "public_oauth_preflight_pass" if ok else "public_oauth_preflight_failed",
            "oauth_metadata_valid": bool(metadata_ok), "metadata_http_status": metadata_status,
            "metadata_error": metadata_error,
            "anonymous_mcp_http_status": status, "anonymous_auth_challenge": challenge,
            "anonymous_mcp_error": None if mcp_ok else mcp_error,
            "retryable": bool(retryable), "probe_scope": "installer_host",
            "external_connectivity_verified": False, "oauth_login_verified": False,
            "next": "Complete OAuth in ChatGPT; anonymous preflight is not user authorization"}


def wait_for_funnel_https(origin: str, *, probe_fn=None, on_retry=None,
                          clock=None, sleep=None) -> dict:
    """Retry temporary readiness failures after owner-confirmed Funnel setup.

    No publication command is repeated here. Maximum six attempts, a 90-second
    scheduling window, and a per-request timeout bounded by remaining time.
    DNS/OS scheduling can exceed socket timeouts; this is not a hard deadline.
    TLS trust errors, redirects, mismatching metadata and missing anonymous 401
    never become successful by retrying.
    """
    probe_fn = probe if probe_fn is None else probe_fn
    clock = time.monotonic if clock is None else clock
    sleep = time.sleep if sleep is None else sleep
    start = clock()
    deadline = start + 90
    delays = (5, 10, 15, 20, 20)
    attempt = 1
    result = probe_fn(origin)
    for delay in delays:
        if result.get("status") == "public_oauth_preflight_pass" or not result.get("retryable"):
            break
        remaining = deadline - clock()
        # Leave time for the two bounded probe requests. No busy-spinning.
        if remaining <= 2:
            break
        delay = min(delay, max(0, remaining - 2))
        if on_retry is not None:
            on_retry(attempt + 1, delay)
        sleep(delay)
        remaining = deadline - clock()
        if remaining <= 0:
            break
        attempt += 1
        result = probe_fn(origin, timeout=min(12, remaining / 2))
    return {**result, "attempts": attempt, "elapsed_seconds": round(clock()-start, 2),
            "retry_exhausted": bool(result.get("retryable"))}
