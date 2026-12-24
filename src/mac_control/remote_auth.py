"""Owner-configured OAuth for standalone remote Mac Control.

No public endpoint is enabled by default. Credentials live outside Git, in
the owner-only data directory. This is an internet-facing execution service:
authorize only intentional owner identities and verify the external URL.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from fastmcp.server.auth import OAuthProxy
from .github_oauth_cache import CachedAllowedGitHubVerifier

from .runtime_paths import DATA_ROOT
from .remote_http import public_service_url


def _read_config(path: Path) -> dict:
    if path.is_symlink() or not path.is_file():
        raise RuntimeError("Remote OAuth config must be a regular file")
    meta = path.stat()
    if hasattr(os, "getuid") and meta.st_uid != os.getuid():
        raise PermissionError("Remote OAuth config must be owned by the service user")
    if meta.st_mode & 0o077 or meta.st_nlink != 1:
        raise PermissionError("Remote OAuth config must have permissions 0600")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Remote OAuth config must be a JSON object")
    return data


def load_config(path: Path | None = None) -> dict:
    config = _read_config(path or (DATA_ROOT / "remote_auth.json"))
    provider = config.get("provider", "github")
    if provider == "local":
        from .local_oauth_keychain import canonical_uuid, HEX
        if set(config) != {"provider", "public_url", "owner_id", "helper_sha256", "client_registration"}:
            raise ValueError("Invalid local OAuth configuration")
        canonical_uuid(config["owner_id"])
        if not isinstance(config["helper_sha256"], str) or not HEX.fullmatch(config["helper_sha256"]):
            raise ValueError("Invalid local OAuth helper checksum")
        if config["client_registration"] not in {"dcr", "cimd"}:
            raise ValueError("Invalid local OAuth registration mode")
        if not isinstance(config["public_url"], str) or config["public_url"].endswith("/"):
            raise ValueError("Noncanonical local OAuth URL")
        public_service_url(config["public_url"])
        return config
    if provider != "github":
        raise ValueError("Unknown OAuth provider")
    required = ("github_client_id", "github_client_secret",
                "public_url", "jwt_signing_key")
    if any(not config.get(k) for k in required):
        raise RuntimeError("Remote OAuth config is missing required fields")
    ids = config.get("github_allowed_ids")
    if not isinstance(ids, list) or not ids or any(
        not isinstance(value, str) or not value.isdecimal() for value in ids
    ):
        raise ValueError("github_allowed_ids must be a list of numeric GitHub account IDs")
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate GitHub account ID")
    if not isinstance(config["github_client_id"], str) or not isinstance(
        config["github_client_secret"], str
    ):
        raise ValueError("Invalid OAuth client configuration")
    if not isinstance(config["jwt_signing_key"], str) or len(config["jwt_signing_key"]) < 32:
        raise ValueError("JWT signing key must be at least 32 characters")
    public_service_url(config["public_url"])
    return config


def build_auth(path: Path | None = None):
    config_path = path or (DATA_ROOT / "remote_auth.json")
    config = load_config(config_path)
    if config.get("provider") == "local":
        from .local_oauth_keychain import NativeKeychain
        from .local_oauth_store import LocalOAuthStore
        from .local_oauth import LocalOAuthProvider
        data = config_path.parent
        key = NativeKeychain(data, config["owner_id"], config["helper_sha256"])
        key.probe()
        store = LocalOAuthStore(data, config["owner_id"], config["public_url"], key)
        return LocalOAuthProvider(public_url=config["public_url"], store=store,
                                  client_registration=config["client_registration"],
                                  owner_cli_home_default=(
                                      data.resolve() == (Path.home() / "MacControlDot/data").resolve()))
    verifier = CachedAllowedGitHubVerifier(
        allowed_ids=set(config["github_allowed_ids"]),
        signing_secret=config["jwt_signing_key"],
        config_path=config_path,
        cache_path=config_path.parent / "github-oauth-cache.enc",
    )
    return OAuthProxy(
        upstream_authorization_endpoint="https://github.com/login/oauth/authorize",
        upstream_token_endpoint="https://github.com/login/oauth/access_token",
        upstream_client_id=config["github_client_id"],
        upstream_client_secret=config["github_client_secret"],
        token_verifier=verifier,
        base_url=config["public_url"].rstrip("/"),
        jwt_signing_key=config["jwt_signing_key"],
        require_authorization_consent=True,
    )
