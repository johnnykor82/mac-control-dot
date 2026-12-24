"""Provider-neutral OAuth install checks; legacy GitHub stays unchanged."""
from __future__ import annotations
import json
import os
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


def probe(origin: str) -> dict:
    """No credentials, redirect, or proxy; only exact public discovery + 401."""
    origin = public_origin(origin)
    parsed = urlsplit(origin)
    prefix = parsed.path.rstrip("/")
    base = parsed._replace(path="", query="", fragment="").geturl()
    discovery = base.rstrip("/") + "/.well-known/oauth-authorization-server" + prefix
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(urllib.request.Request(discovery, headers={"Accept": "application/json"}),
                         timeout=12) as result:
            content = result.read(65537)
        metadata = json.loads(content) if len(content) <= 65536 else {}
        metadata_ok = (isinstance(metadata, dict) and str(metadata.get("issuer", "")).rstrip("/") == origin
                       and metadata.get("authorization_endpoint") == origin + "/authorize"
                       and metadata.get("token_endpoint") == origin + "/token")
    except (OSError, ValueError, urllib.error.URLError):
        metadata_ok = False
    request = urllib.request.Request(origin + "/mcp", method="POST",
        data=b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
        headers={"Content-Type": "application/json", "Accept": "application/json,text/event-stream"})
    try:
        with opener.open(request, timeout=12) as result:
            status = result.status
            challenge = bool(result.headers.get("WWW-Authenticate"))
    except urllib.error.HTTPError as error:
        status = error.code
        challenge = bool(error.headers.get("WWW-Authenticate"))
    except (OSError, ValueError, urllib.error.URLError):
        status, challenge = None, False
    ok = metadata_ok and status == 401 and challenge
    return {"status": "public_oauth_preflight_pass" if ok else "public_oauth_preflight_failed",
            "oauth_metadata_valid": bool(metadata_ok), "anonymous_mcp_http_status": status,
            "anonymous_auth_challenge": challenge, "oauth_login_verified": False,
            "next": "Complete OAuth in ChatGPT; anonymous preflight is not user authorization"}
