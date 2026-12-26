#!/usr/bin/env python3
"""Local owner OAuth enrollment. Never prints keys, password, OAuth codes or tokens."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import uuid

# Also usable by the installer running a plain Python interpreter, before
# FastMCP imports. Resolve only the source adjacent to this shipped script.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from mac_control.local_oauth_keychain import (
    HELPER_NAME, HEX, NativeKeychain, canonical_uuid, file_hash, private_dir, private_file,
)
from mac_control.local_oauth_store import LocalOAuthStore, StateError

try:
    from .setup_github_oauth import destination, public_origin, save_new_config
except ImportError:
    from setup_github_oauth import destination, public_origin, save_new_config

DEFAULT_ROOT = Path.home() / "MacControlDot"
PENDING = ".local-oauth-provision.json"
DISPLAY = re.compile(r"[0-9A-F]{10}\Z")
GRANT_ID = re.compile(r"[0-9a-f]{32}\Z")


def validate_local(config):
    if (not isinstance(config, dict) or set(config) != {
            "provider", "public_url", "owner_id", "helper_sha256", "client_registration"}
            or config.get("provider") != "local"):
        raise ValueError("Invalid local OAuth configuration")
    canonical_uuid(config["owner_id"])
    if not isinstance(config["helper_sha256"], str) or not HEX.fullmatch(config["helper_sha256"]):
        raise ValueError("Invalid local OAuth helper checksum")
    if config["client_registration"] not in {"dcr", "cimd"}:
        raise ValueError("Invalid local OAuth registration mode")
    if config["public_url"] != config["public_url"].rstrip("/"):
        raise ValueError("Noncanonical local OAuth URL")
    if public_origin(config["public_url"]) != config["public_url"]:
        raise ValueError("Noncanonical local OAuth URL")
    return config


def _read(path):
    private_file(path)
    if path.stat().st_size > 8192:
        raise ValueError("Local OAuth configuration too large")
    result = json.loads(path.read_text())
    if not isinstance(result, dict):
        raise ValueError("Invalid local OAuth configuration")
    return result


@contextmanager
def _lock(data):
    path = data / ".local-oauth-setup.lock"
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        private_file(path)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def _compile_helper(stage):
    if sys.platform != "darwin" or os.getuid() == 0:
        raise RuntimeError("Local OAuth requires a non-root macOS user")
    source = Path(__file__).resolve().with_name("local_oauth_keychain.swift")
    if not source.is_file() or source.is_symlink() or stage.exists() or stage.is_symlink():
        raise RuntimeError("Unsafe local OAuth helper build path")
    for command in [
        ["/usr/bin/xcrun", "swiftc", "-O", str(source), "-o", str(stage)],
        ["/usr/bin/codesign", "--force", "--sign", "-", "--identifier",
         "org.maccontrol.dot.oauth-keychain", "--options", "runtime", str(stage)],
        ["/usr/bin/codesign", "--verify", "--strict", str(stage)],
    ]:
        result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=180, check=False)
        if result.returncode:
            raise RuntimeError("Local OAuth helper build/signature failed")
    stage.chmod(0o700)
    private_file(stage, executable=True)


def _unlock_login_keychain():
    """Proactively unlock the login keychain before the helper runs.

    The Swift helper never unlocks automatically; the guided script does it
    here so the owner authenticates once, before the long helper build. The
    password is entered by the owner in this Terminal or in the macOS
    SecurityAgent dialog: stdin/stdout of unlock-keychain are inherited and
    its output is never captured, printed or logged.
    """
    keychain = str(Path.home() / "Library/Keychains/login.keychain-db")
    print("Adding the local OAuth key requires an unlocked login keychain.")
    print("The installer will now run:")
    print("  security unlock-keychain " + keychain)
    print("  security set-keychain-settings -t 36000 " + keychain)
    state = subprocess.run(["security", "show-keychain-info", keychain],
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False)
    if state.returncode == 0:
        print("The login keychain is already unlocked; no password will be requested.")
    else:
        print("The login keychain is locked; enter your password in this Terminal or in the")
        print("macOS dialog that appears. Never enter your password in chat.")
    # Inherit stdin/stdout: the owner authenticates in the Terminal or the
    # SecurityAgent dialog; the password must never pass through this process.
    subprocess.run(["security", "unlock-keychain", keychain], check=False)
    subprocess.run(["security", "set-keychain-settings", "-t", "36000", keychain],
                   capture_output=True, check=False)


def _provision(data, origin, mode):
    """Retry a partial enrollment without overwriting an existing key/helper."""
    pending = data / PENDING
    helper = data / HELPER_NAME
    if pending.exists() or pending.is_symlink():
        record = _read(pending)
        config = validate_local(record.get("config"))
        if set(record) != {"config", "stage"} or config["public_url"] != origin or config["client_registration"] != mode:
            raise RuntimeError("Pending local OAuth enrollment needs owner review")
        expected_stage = ".local-oauth-helper-" + config["owner_id"]
        if record["stage"] != expected_stage:
            raise RuntimeError("Unknown local OAuth helper stage")
        stage = data / expected_stage
    else:
        if helper.exists() or helper.is_symlink():
            raise RuntimeError("Existing untracked OAuth helper; no overwrite")
        owner_id = str(uuid.uuid4())
        stage = data / (".local-oauth-helper-" + owner_id)
        try:
            _compile_helper(stage)
            config = {"provider": "local", "public_url": origin, "owner_id": owner_id,
                      "helper_sha256": file_hash(stage), "client_registration": mode}
            save_new_config(pending, {"config": config, "stage": stage.name})
        except Exception:
            # Only our new stage is eligible for cleanup; no existing helper.
            if stage.is_file() and not stage.is_symlink() and stage.stat().st_uid == os.getuid():
                stage.unlink()
            raise
    if not helper.exists() and not helper.is_symlink():
        private_file(stage, executable=True)
        if file_hash(stage) != config["helper_sha256"]:
            raise RuntimeError("Staged local OAuth helper changed")
        os.link(stage, helper)
    if stage.exists() or stage.is_symlink():
        # A previous link may have succeeded immediately before an interruption.
        st, installed = stage.lstat(), helper.lstat()
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or
                (st.st_dev, st.st_ino) != (installed.st_dev, installed.st_ino)
                or st.st_nlink != 2 or file_hash(stage) != config["helper_sha256"]):
            raise RuntimeError("Unknown local OAuth staging state")
        stage.unlink()
    return config


def configure(root, origin, *, client_registration="dcr", interactive=None, input_fn=input):
    """Owner-led enrollment; called by guided setup. No Funnel, no server start."""
    if interactive is None:
        interactive = sys.stdin.isatty() and sys.stdout.isatty()
    if not interactive:
        raise RuntimeError("Run local OAuth setup in the owner's interactive Terminal")
    path = destination(Path(root))
    data = private_dir(path.parent)
    origin = public_origin(origin)
    if client_registration not in {"dcr", "cimd"}:
        raise ValueError("Unknown OAuth registration mode")
    with _lock(data):
        if path.exists() or path.is_symlink():
            raise FileExistsError("OAuth configuration already exists; no migration or overwrite")
        print("Mac Control Dot local OAuth: the Mac will store a persistent key locally.")
        print("Authorize this Mac in the native macOS dialog. Never enter your password in chat.")
        if input_fn("Type LOCAL to configure local OAuth: ").strip().casefold() not in ("", "local"):
            raise RuntimeError("Owner cancelled local OAuth setup")
        _unlock_login_keychain()
        config = _provision(data, origin, client_registration)
        key = NativeKeychain(data, config["owner_id"], config["helper_sha256"])
        key.initialize()
        key.probe()
        LocalOAuthStore(data, config["owner_id"], origin, key, create=True)
        save_new_config(path, config)
        pending = data / PENDING
        private_file(pending)
        pending.unlink()
    return check(root)


def open_local(root, *, probe=True):
    path = destination(Path(root))
    config = validate_local(_read(path))
    data = private_dir(path.parent)
    key = NativeKeychain(data, config["owner_id"], config["helper_sha256"])
    if probe:
        key.probe()
    store = LocalOAuthStore(data, config["owner_id"], config["public_url"], key)
    return config, key, store


def purge_keychain(root):
    """Only called by the owner-confirmed full purge, never normal uninstall."""
    preliminary = Path(root).expanduser() / "data"
    if not any((preliminary / name).exists() or (preliminary / name).is_symlink()
               for name in ("remote_auth.json", PENDING)):
        return False
    path = destination(Path(root))
    data = private_dir(path.parent)
    if path.exists() or path.is_symlink():
        config = _read(path)
        if config.get("provider", "github") != "local":
            return False
        config = validate_local(config)
    else:
        pending = data / PENDING
        if not pending.exists() and not pending.is_symlink():
            return False
        config = validate_local(_read(pending).get("config"))
        helper = data / HELPER_NAME
        if not helper.exists() and not helper.is_symlink():
            return False  # provisioning never invoked a helper/key creation
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise RuntimeError("Full removal of the local OAuth key requires the owner's interactive macOS confirmation")
    key = NativeKeychain(data, config["owner_id"], config["helper_sha256"])
    key.remove()
    return True


def check(root):
    config, _, _ = open_local(root)
    return {"status": "config_valid", "provider": "local",
            "public_url": config["public_url"], "approved_owner_ids": [config["owner_id"]],
            "client_registration": config["client_registration"],
            "helper_sha256": config["helper_sha256"], "keychain": "ready",
            "oauth_login_verified": False, "secret_values": "not_displayed"}


def _safe_pending(store):
    return [{"code": value["display"], "client": value["client"], "callback": value["redirect"],
             "resource": value["resource"], "scope": value["scope"], "expires_at": value["until"]}
            for value in store.pending_list()]


def cli(root, action, selector=None, *, input_fn=input, interactive=None):
    if interactive is None:
        interactive = sys.stdin.isatty() and sys.stdout.isatty()
    if action != "status" and not interactive:
        raise RuntimeError("OAuth owner operations require an interactive Terminal and macOS authentication")
    config, key, store = open_local(root)
    if action == "status":
        return {"provider": "local", "registration": config["client_registration"],
                "pending": _safe_pending(store), "connections": store.active_grants(),
                "credentials_displayed": False}
    if action == "pair":
        if not isinstance(selector, str) or not DISPLAY.fullmatch(selector):
            raise ValueError("Use the matching ten-character code shown in the ChatGPT authorization page")

        def confirm(record, payload):
            print("Confirm exactly the matching browser request:")
            print(json.dumps({"matching_code": record["display"], "callback": record["redirect"],
                              "resource": record["resource"], "client": record["client"],
                              "scopes": record["scope"], "expires_at": record["until"]}, indent=2))
            if input_fn("Type APPROVE to authorize this connection: ").strip().casefold() not in ("", "approve"):
                raise RuntimeError("Owner cancelled")
            return key.approve(payload)

        store.approve(selector, confirm)
        return {"status": "approved", "next": "Return to the ChatGPT authorization browser tab"}
    if action in {"revoke", "reset"}:
        which = "all" if action == "reset" else selector
        if which != "all" and (not isinstance(which, str) or not GRANT_ID.fullmatch(which)):
            raise ValueError("Choose a connection ID from auth status")
        confirmation = "RESET" if which == "all" else "REVOKE"
        print("This operation revokes " + ("all local OAuth connections and registrations" if which == "all" else
                                           "the selected OAuth connection"))
        if input_fn("Type " + confirmation + " to continue: ").strip().casefold() not in ("", confirmation.casefold()):
            raise RuntimeError("Owner cancelled")
        count = store.owner_revoke(which, key.approve)
        return {"status": "revoked", "connections_revoked": count, "key_rotated": False}
    raise ValueError("Unknown local OAuth operation")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    sub = parser.add_subparsers(dest="action", required=True)
    setup = sub.add_parser("configure")
    setup.add_argument("--public-url", required=True)
    setup.add_argument("--client-registration", choices=("dcr", "cimd"), default="dcr")
    sub.add_parser("check")
    sub.add_parser("status")
    sub.add_parser("pair").add_argument("selector")
    sub.add_parser("revoke").add_argument("selector")
    sub.add_parser("reset")
    args = parser.parse_args(argv)
    try:
        if args.action == "configure":
            result = configure(args.root, args.public_url, client_registration=args.client_registration)
        elif args.action == "check":
            result = check(args.root)
        else:
            result = cli(args.root, args.action, getattr(args, "selector", None))
    except (OSError, RuntimeError, StateError, ValueError, subprocess.SubprocessError, KeyboardInterrupt, EOFError) as error:
        # Fixed type only: never print a traceback that might include credentials.
        print("Local OAuth operation stopped: " + type(error).__name__, file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
