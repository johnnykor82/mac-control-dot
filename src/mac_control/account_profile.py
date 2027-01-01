"""Stable authenticated account identity for OpenAI MCP multi-account UI.

Each provider has an immutable opaque identifier.
Never derive an identity from the OAuth client registration, token, email,
untrusted tool arguments, or an arbitrarily selected local allowlist entry.
"""
from __future__ import annotations

from fastmcp.server.dependencies import get_access_token

from .audit_middleware import record_profile_verification
from .remote_auth import load_config

OUTPUT_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
        "id": {
            "type": "string",
            "minLength": 1,
            "pattern": r"\S",
            "description": (
                "Immutable, opaque GitHub provider profile identifier. "
                "Stable across reconnection and token refresh."
            ),
        }
    },
    "required": ["id"],
    "additionalProperties": False,
}


def _verified_profile(report=None) -> tuple[str, str]:
    """Resolve actual verified provider and subject exactly once.

    `report(provider, subject, status, resource_match)` is an optional
    outcome sink used only by the get_profile path to record its server-side
    verification event. Shared principal validation (authenticated_principal,
    fs_import_* principals) passes no sink and records no event; the
    identity/resource checks themselves are identical for every caller.
    """
    token = get_access_token()
    subject = getattr(token, "subject", None)
    config = load_config()
    if config.get("provider") == "local":
        claims = getattr(token, "claims", {})
        resource = config["public_url"] + "/mcp"
        identity_ok = (subject == config["owner_id"]
                       and isinstance(claims, dict)
                       and claims.get("provider") == "local")
        resource_ok = (isinstance(claims, dict)
                       and claims.get("aud") == resource
                       and str(claims.get("iss", "")).rstrip("/") == config["public_url"]
                       and getattr(token, "resource", None) == resource)
        if report is not None:
            # Server-side verification event; not a user approval/consent record.
            report(provider="local", subject=subject,
                   status="verified" if identity_ok and resource_ok else "denied",
                   resource_match=resource_ok)
        if not (identity_ok and resource_ok):
            raise PermissionError("Authenticated local owner identity unavailable")
        return "local-owner", subject
    if not isinstance(subject, str) or not subject.isascii() or not subject.isdecimal():
        if report is not None:
            report(provider="github", subject=subject,
                   status="denied", resource_match=None)
        raise PermissionError("Authenticated GitHub profile identity unavailable")
    if subject not in config["github_allowed_ids"]:
        if report is not None:
            report(provider="github", subject=subject,
                   status="denied", resource_match=None)
        raise PermissionError("Authenticated GitHub profile not approved")
    if report is not None:
        report(provider="github", subject=subject,
               status="verified", resource_match=None)
    return "github", subject


def authenticated_profile() -> dict[str, str]:
    # The profile_verification event belongs to this get_profile path only;
    # every other consumer of _verified_profile stays event-free.
    def report(**outcome):
        record_profile_verification(**outcome)
    _, subject = _verified_profile(report=report)
    return {"id": subject}


def authenticated_principal() -> str:
    provider, subject = _verified_profile()
    return provider + ":" + subject


def _record_local_login():
    """Only a successful authenticated MCP get_profile establishes local login evidence."""
    config = load_config()
    if config.get("provider") != "local":
        return
    from .runtime_paths import DATA_ROOT
    from .local_oauth_keychain import NativeKeychain, private_dir, private_file
    from .local_oauth_store import LocalOAuthStore
    import os, json, secrets
    from pathlib import Path
    root = DATA_ROOT.parent
    release = Path(__file__).resolve().parents[2]
    # Source/test servers must never mark a real installation accepted.
    if (not (root / ".mac-control-dot-installer-owned").is_file()
            or not (root / "current").is_symlink() or (root / "current").resolve() != release):
        return
    token = get_access_token()
    grant = token.claims.get("local_grant")
    if not isinstance(grant, str) or len(grant) != 32:
        return
    data = private_dir(DATA_ROOT)
    key = NativeKeychain(data, config["owner_id"], config["helper_sha256"])
    store = LocalOAuthStore(data, config["owner_id"], config["public_url"], key)
    if not store.record_use(grant):
        raise PermissionError("Local OAuth grant is no longer active")
    marker = data / "oauth-acceptance.json"
    if marker.exists() or marker.is_symlink():
        private_file(marker)
    temp = data / (".oauth-acceptance-" + secrets.token_hex(8))
    record = {"authenticated_mcp_success": True, "provider": "local",
              "endpoint": config["public_url"] + "/mcp",
              "release": str(release), "grant": grant}
    fd = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w") as out:
            json.dump(record, out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, marker)
    finally:
        temp.unlink(missing_ok=True)


def register(mcp, *, local=False) -> None:
    """Expose only on authenticated remote MCP, not local anonymous preview."""
    # Preserve the exact published GitHub tool contract on old installations.
    # The new provider changes only the explanatory text, not the shape.
    output = OUTPUT_SCHEMA
    if local:
        import copy
        output = copy.deepcopy(OUTPUT_SCHEMA)
        output["properties"]["id"]["description"] = "Immutable, opaque local owner identifier. Stable across reconnection and token refresh."
    @mcp.tool(
        name="get_profile",
        description=(
            ("Return the local owner profile represented by this request's verified " if local else
             "Return the GitHub profile represented by this request's verified ") +
            "OAuth credentials. Its opaque ID stays constant across reconnection "
            "and token refresh."
        ),
        annotations={
                        'readOnlyHint': True,
                        'destructiveHint': False,
                        'idempotentHint': True,
                        'openWorldHint': False,
                    },
        output_schema=output,
        meta={"openai/profile": True},
    )
    def get_profile() -> dict[str, str]:
        result = authenticated_profile()
        _record_local_login()
        return result
