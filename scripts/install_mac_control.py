#!/usr/bin/env python3
"""Versioned, non-destructive local-stdio installation for Mac Control.

This is NOT an installer for the public remote HTTPS/OAuth service.
Run --plan first. --install provisions Python packages and writes under
~/MacControlDot only (or --root).
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import errno
import fcntl
import hashlib
import json
import re
import os
import plistlib
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time

try:
    from scripts.runtime_tools import find_uv
except ModuleNotFoundError:
    # Direct invocation: python3 scripts/<name>.py.
    from runtime_tools import find_uv

SOURCE = Path(__file__).resolve().parents[1]
if str(SOURCE / "src") not in sys.path:
    sys.path.insert(0, str(SOURCE / "src"))
DEFAULT_ROOT = Path.home() / "MacControlDot"
COPY_DIRS = ("src", "scripts", "bin", "requirements")
COPY_FILES = ("README.md", "README.ru.md", "AGENT_INSTALL.md",
              "AGENT_WORKSPACE_POLICY.md", "SECURITY.md", "LICENSE",
              "docs/GITHUB_OAUTH_SETUP.md", "docs/REMOTE_ACCESS_GUIDE.md",
              "docs/LOCAL_OAUTH_SETUP.md", "docs/LOCAL_OAUTH_SPEC.md",
              "docs/INSTALL_CONTENTS.md", "docs/ATTACHMENT_IMPORT_SPEC.md", "docs/MCLOG.md", "docs/PUBLIC_RELEASE_GATES.md",
              "docs/RELEASE_NOTES_BETA.md", "docs/DOT-PLAN.md", "docs/NATIVE_GUI.md", "docs/DOT-MACOS-ACCEPTANCE.md", "docs/CHATGPT_LINK_ROUTING_DIAGNOSTICS.md",
              "docs/CHATGPT_SETUP.ru.md", "docs/CAPABILITIES.md", "docs/CAPABILITIES.ru.md",
              "docs/TOOLS.md", "docs/TOOLS.ru.md", "docs/TOOL_ARGUMENT_ERRORS.md", "docs/TOOL_ARGUMENT_COMPATIBILITY_FR025.md",
              "docs/WORKSPACE_MIGRATION.md",
              "docs/WORKSPACE_MIGRATION.ru.md", "docs/DIAGNOSTICS_FIX.md",
              "docs/DIAGNOSTICS_FIX.ru.md", "docs/SPEC_SHARED_FUNNEL.md",
              "docs/SPEC_SHARED_FUNNEL.ru.md")


def run(argv: list[str], **kwargs) -> subprocess.CompletedProcess:
    kwargs.setdefault("timeout", 600)
    kwargs.setdefault("check", True)
    return subprocess.run(argv, text=True, **kwargs)


def source_id() -> str:
    # A change to any file copied by the installer creates a new release.
    digest = hashlib.sha256()
    for path in install_sources():
        digest.update(path.relative_to(SOURCE).as_posix().encode())
        digest.update(path.read_bytes())
        # Updater may preserve the same bytes while fixing broken executable
        # metadata in a source archive. Never reuse a previously staged,
        # non-executable release snapshot for that corrected payload.
        digest.update(b"\x01" if path.stat().st_mode & 0o111 else b"\x00")
    identity = "source"
    try:
        sha = run(["git", "-C", str(SOURCE), "rev-parse", "HEAD"],
                  capture_output=True, timeout=10).stdout.strip()
        if len(sha) == 40 and all(c in "0123456789abcdef" for c in sha):
            identity = sha[:12]
    except (OSError, subprocess.CalledProcessError):
        pass
    return identity + "-" + digest.hexdigest()[:12]


def _require_product_root(root: Path) -> None:
    """Never adopt the former product, even through an alias/custom root."""
    root = root.expanduser().absolute()
    if any(p.is_symlink() for p in (root, *root.parents)):
        raise RuntimeError("Refusing symlink installation root")
    previous = Path.home() / "MacControlMCP"
    if (root == previous or previous in root.parents or root in previous.parents
            or any((p / ".mac-control-installer-owned").exists()
                   for p in (root, *root.parents))):
        raise RuntimeError("Refusing another product's installation root")


def paths(root: Path) -> dict[str, Path]:
    _require_product_root(root)
    root = root.expanduser().resolve()
    return {"root": root, "data": root / "data", "releases": root / "releases",
            "current": root / "current", "release": root / "releases" / source_id()}


def install_sources() -> list[Path]:
    """Explicit release payload; never copy arbitrary local files or symlinks."""
    entries = (SOURCE / "scripts/install_manifest.txt").read_text().splitlines()
    paths = []
    for entry in entries:
        relative = Path(entry)
        if (not entry or relative.is_absolute() or ".." in relative.parts
                or not (relative.parts[0] in COPY_DIRS or entry in COPY_FILES)):
            raise RuntimeError("Invalid installation manifest entry")
        path = SOURCE / relative
        if not path.is_file() or any(parent.is_symlink() for parent in
                                     [path, *list(path.parents)[:len(relative.parts) - 1]]):
            raise RuntimeError("Missing or symlink installation source: " + entry)
        paths.append(path)
    return paths


def copy_source(release: Path) -> None:
    for source in install_sources():
        target = release / source.relative_to(SOURCE)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)


def smoke(release: Path, data: Path) -> None:
    py = release / ".venv/bin/python"
    env = {**os.environ, "PYTHONPATH": str(release / "src") + os.pathsep + str(release),
           "MAC_CONTROL_DATA_ROOT": str(data), "PYTHONNOUSERSITE": "1"}
    statement = ("from mac_control.legacy_adapter import inspect_existing_handlers; "
                 "x=inspect_existing_handlers(); assert len(x) == 73; "
                 "from scripts.dev_mcp_server import make_server; "
                 "assert make_server(include_mutations=True)")
    run([str(py), "-P", "-B", "-c", statement], cwd=release,
        env=env, capture_output=True, timeout=60)


def _verified_release(root: Path, candidate: Path) -> Path:
    releases = root / "releases"
    if not candidate.is_dir() or candidate.is_symlink() or candidate.parent != releases:
        raise RuntimeError("Refusing non-owned or missing release directory")
    if not (candidate / "bin/mac-control-stdio-mcp.sh").is_file() or not (candidate / "src/mac_control/dot_product.py").is_file():
        raise RuntimeError("Release is not a Mac Control Dot installation")
    return candidate


# Versioned releases are immutable installer-owned snapshots.
_RELEASE_ID = re.compile(r"(?:source-[0-9a-f]{12}|[0-9a-f]{12}-[0-9a-f]{12,16})\Z")
_RELEASE_TOP = {
    ".venv", "AGENT_INSTALL.md", "AGENT_WORKSPACE_POLICY.md",
    "BETA_SOURCE_MANIFEST.txt", "bin", "build", "contracts", "docs", "LICENSE",
    "README.md", "README.ru.md", "requirements", "scripts",
    "SECURITY.md", "src", "tests",
}


def _release_bytes(folder: Path) -> int:
    """Estimate actual on-disk bytes, without following links."""
    total = 0
    for base, directories, files in os.walk(folder, followlinks=False):
        for name in (*directories, *files):
            entry = Path(base) / name
            try:
                total += entry.lstat().st_blocks * 512
            except FileNotFoundError:
                continue
    return total


def _release_cleanup_locked(root: Path, *, dry_run: bool = True) -> dict:
    """Remove only verified, unreferenced Mac Control release snapshots.

    The caller must hold the installer lifecycle lock. Current and previous
    remain available for rollback; no user data or service state is touched.
    """
    root = root.resolve()
    releases = root / "releases"
    marker = root / ".mac-control-dot-installer-owned"
    if (not marker.is_file() or marker.is_symlink()
            or marker.stat().st_uid != os.getuid()):
        raise RuntimeError("Refusing cleanup without owned installation marker")
    if (not releases.is_dir() or releases.is_symlink()
            or releases.stat().st_uid != os.getuid()):
        raise RuntimeError("Unsafe releases directory")
    preserved = set()
    for label in ("current", "previous"):
        pointer = root / label
        if pointer.exists() or pointer.is_symlink():
            if not pointer.is_symlink():
                raise RuntimeError("Unsafe activation pointer: " + label)
            preserved.add(_verified_release(root, pointer.resolve()))
    if not (root / "current").is_symlink():
        raise RuntimeError("No verified active release; cleanup refused")
    if any(root.glob(".pending-current-*")) or any(root.glob(".pending-previous-*")):
        raise RuntimeError("Activation is in progress; cleanup refused")
    candidates, skipped = [], []
    for item in sorted(releases.iterdir()):
        if item in preserved:
            continue
        if item.is_symlink() or not item.is_dir() or not _RELEASE_ID.fullmatch(item.name):
            skipped.append({"path": str(item), "reason": "unrecognized_or_unsafe"})
            continue
        if (item.stat().st_uid != os.getuid()
                or (item / ".venv").is_symlink()
                or not (item / ".venv/bin/python").is_file()
                or {entry.name for entry in item.iterdir()} - _RELEASE_TOP):
            skipped.append({"path": str(item), "reason": "unverified_or_extra_files"})
            continue
        try:
            _verified_release(root, item)
        except RuntimeError:
            skipped.append({"path": str(item), "reason": "unverified_release"})
            continue
        candidates.append({"path": str(item), "bytes": _release_bytes(item)})
    removed, errors = [], []
    if not dry_run:
        for item in candidates:
            path = Path(item["path"])
            # Recheck immediately before deletion while the lifecycle lock is held.
            if path in preserved or path.is_symlink():
                errors.append({"path": str(path), "error": "release_changed"})
                continue
            try:
                _verified_release(root, path)
                shutil.rmtree(path)
                removed.append(item)
            except (OSError, RuntimeError) as exc:
                errors.append({"path": str(path), "error": type(exc).__name__})
    return {
        "status": "dry_run" if dry_run else "cleaned",
        "protected": [str(path) for path in sorted(preserved)],
        "candidates": candidates,
        "skipped": skipped,
        "removed": removed,
        "errors": errors,
        "reclaimable_bytes": sum(item["bytes"] for item in candidates),
        "reclaimed_bytes": sum(item["bytes"] for item in removed),
    }


def releases_cleanup(root: Path, *, dry_run: bool = True) -> dict:
    with _lifecycle_lock(root) as locked_root:
        return _release_cleanup_locked(locked_root, dry_run=dry_run)


def _atomic_pointer(root: Path, name: str, target: Path) -> None:
    pointer = root / name
    if pointer.exists() and not pointer.is_symlink():
        raise RuntimeError("Refusing to replace non-symlink " + name)
    tmp = root / (".pending-" + name + "-" + os.urandom(6).hex())
    os.symlink(target, tmp)
    os.replace(tmp, pointer)


def _remote_service_module():
    try:
        from scripts import setup_remote_service
    except ModuleNotFoundError:
        import setup_remote_service
    return setup_remote_service


def _remote_plist_exists() -> bool:
    path = Path.home() / "Library/LaunchAgents/org.maccontrol.dot.remote.plist"
    return path.exists() or path.is_symlink()


def _lock_directory(path: Path, *, private: bool = False) -> None:
    if path.is_symlink():
        raise RuntimeError("Lifecycle lock directory cannot be a symlink")
    path.mkdir(parents=True, mode=0o700, exist_ok=True)
    info = path.lstat()
    forbidden = 0o077 if private else 0o022
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & forbidden):
        raise RuntimeError("Lifecycle lock directory has unsafe ownership or permissions")


@contextmanager
def _lifecycle_lock(root: Path, *, timeout: float = 15):
    """Serialize provisioning, pointer recovery and removal for this install.

    The persistent lock is never unlinked: waiters must continue to lock the
    same inode even after uninstall preserves the data directory.
    """
    if sys.platform != "darwin" or os.geteuid() == 0:
        raise RuntimeError("Installation lifecycle requires a non-root macOS user")
    root = root.expanduser().absolute()
    _require_product_root(root)
    _lock_directory(root)
    root = root.resolve()
    _lock_directory(root / "data")
    _lock_directory(root / "data/run", private=True)
    path = root / "data/run/install-lifecycle.lock"
    if path.is_symlink():
        raise RuntimeError("Lifecycle lock file cannot be a symlink")
    flags = os.O_RDWR | os.O_CREAT | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
            raise RuntimeError("Lifecycle lock must be an owner-only regular file with one link")
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as error:
                if error.errno not in (errno.EACCES, errno.EAGAIN):
                    raise
                if time.monotonic() >= deadline:
                    raise RuntimeError("Another installation lifecycle operation is busy; retry after it finishes") from None
                time.sleep(min(0.05, max(0, deadline - time.monotonic())))
        yield root
    finally:
        # Closing this non-inherited descriptor releases flock on every exit,
        # including an interrupt during the protected operation.
        os.close(fd)


def _activate_release(root: Path, target: Path) -> None:
    """Switch release and restart only an existing verified remote service."""
    with _lifecycle_lock(root) as locked_root:
        _activate_release_locked(locked_root, target)


def _activate_release_locked(root: Path, target: Path) -> None:
    # A concurrent uninstall may have removed a previously checked target
    # before this operation acquired the lifecycle lock.
    target = _verified_release(root, target)
    current, previous = root / "current", root / "previous"
    active = _verified_release(root, current.resolve()) if current.is_symlink() else None
    if active == target:
        return
    saved_previous = _verified_release(root, previous.resolve()) if previous.is_symlink() else None
    service = _remote_service_module() if active is not None and _remote_plist_exists() else None
    remote_loaded = bool(service and service.status(root)["status"] in ("running", "loaded"))
    remote_restarted = False
    try:
        if active is not None:
            _atomic_pointer(root, "previous", active)
        _atomic_pointer(root, "current", target)
        if remote_loaded:
            service.restart_if_installed(root)
            remote_restarted = True
    except BaseException as error:
        if active is not None:
            _atomic_pointer(root, "current", active)
        elif current.is_symlink():
            current.unlink()
        if saved_previous is None:
            if previous.is_symlink():
                previous.unlink()
        else:
            _atomic_pointer(root, "previous", saved_previous)
        restore_errors = []
        try:
            if remote_restarted:
                service.restart_if_installed(root)
            elif (remote_loaded and isinstance(error, service.RestartError)
                  and error.service_stopped is True):
                service.start(root)
        except Exception as restore_error:
            restore_errors.append(restore_error)
        if restore_errors:
            raise RuntimeError("Previous release restored, but an owned service could not be restarted") from restore_errors[0]
        raise


def rollback(root: Path) -> dict:
    root = root.expanduser().resolve()
    if not root.is_dir():
        raise RuntimeError("No previous Mac Control Dot release available")
    with _lifecycle_lock(root) as root:
        pointer = root / "previous"
        if not pointer.is_symlink():
            raise RuntimeError("No previous Mac Control Dot release available")
        target = _verified_release(root, pointer.resolve())
        data = root / "data"
        auth_config = data / "remote_auth.json"
        if auth_config.exists() and not (target / "src/mac_control/local_oauth.py").is_file():
            if auth_config.is_symlink() or auth_config.stat().st_mode & 0o077:
                raise RuntimeError("OAuth configuration is unsafe; rollback refused")
            config = json.loads(auth_config.read_text())
            if config.get("provider") == "local":
                raise RuntimeError("Previous release lacks local OAuth; preserve the current authorized configuration")
        from mac_control.workspace_config import resolve as workspace_status
        if (workspace_status(data)["configured"] and
                not (target / "src/mac_control/workspace_config.py").is_file()):
            raise RuntimeError("Previous release lacks external workspace support; rollback would lose access to projects")
        smoke(target, data)
        _activate_release_locked(root, target)
        from mac_control.workspace_config import resolve as workspace_status
        return {"status": "rolled_back", "active": str(target),
                "workspace": workspace_status(data), "data_preserved": True, "stable_modified": False}


def uninstall(root: Path) -> dict:
    root = root.expanduser().resolve()
    marker = root / ".mac-control-dot-installer-owned"
    if not marker.is_file() or marker.is_symlink():
        raise RuntimeError("Install ownership marker missing; refuse uninstall")
    with _lifecycle_lock(root) as locked_root:
        return _uninstall_locked(locked_root)


def _uninstall_locked(root: Path) -> dict:
    marker = root / ".mac-control-dot-installer-owned"
    if not marker.is_file() or marker.is_symlink():
        raise RuntimeError("Install ownership marker missing; refuse uninstall")
    current = root / "current"
    previous = root / "previous"
    for link in (current, previous):
        if link.exists() and not link.is_symlink():
            raise RuntimeError("Non-symlink activation pointer; refusing uninstall")
    releases = root / "releases"
    if not releases.is_dir() or releases.is_symlink():
        raise RuntimeError("Mac Control Dot release folder not valid")
    targets = list(releases.iterdir())
    for target in targets:
        _verified_release(root, target)
    ownership = root / "data/gui-owned.json"
    app = None
    if ownership.exists() or ownership.is_symlink():
        if ownership.is_symlink():
            raise RuntimeError("Untrusted Mac Control Dot GUI ownership record")
        owned = json.loads(ownership.read_text())
        app = root / "apps/MacControlDot.app"
        if owned != {"app": str(app), "bundle": "org.maccontrol.dot.gui",
                     "installed_by": str(root)}:
            raise RuntimeError("GUI ownership record is inconsistent")
        if app.exists() or app.is_symlink():
            if app.is_symlink() or not app.is_dir():
                raise RuntimeError("Mac Control Dot GUI app path is unsafe")
            with (app / "Contents/Info.plist").open("rb") as fp:
                import plistlib
                if plistlib.load(fp).get("CFBundleIdentifier") != "org.maccontrol.dot.gui":
                    raise RuntimeError("Refusing to remove unrelated GUI app")
    try:
        from scripts.setup_network import assert_public_route_safe_for_uninstall
    except ModuleNotFoundError:
        from setup_network import assert_public_route_safe_for_uninstall
    assert_public_route_safe_for_uninstall(root, known_remote_service=_remote_plist_exists())
    if _remote_plist_exists():
        _remote_service_module().remove_if_installed(root)
    if app is not None and app.exists():
        # The helper may still be serving GUI requests: stop the exact owned
        # process before removing its executable.
        try:
            from scripts.setup_gui_dependency import _stop_owned_app
        except ModuleNotFoundError:
            from setup_gui_dependency import _stop_owned_app
        _stop_owned_app(app)
        # Keep a recoverable backup in the user's preserved data folder.
        backup = root / "data/backups" / ("gui-uninstalled-" + os.urandom(6).hex() + ".app")
        backup.parent.mkdir(parents=True, exist_ok=True)
        app.rename(backup)
    if ownership.exists():
        ownership.unlink()
    for link in (current, previous):
        link.unlink(missing_ok=True)
    for target in targets:
        shutil.rmtree(target)
    releases.rmdir()
    # Remove only CLI shims created for this root, not unrelated user commands.
    try:
        from scripts.setup_cli_commands import unregister
    except ModuleNotFoundError:
        from setup_cli_commands import unregister
    unregister(root)
    # The manager launcher lives outside the release snapshots; unregister()
    # owns CLI shims and the shared PATH block, not this installer artifact.
    _remove_manager_launcher(root)
    marker.unlink()
    return {"status": "uninstalled", "removed_releases": len(targets),
            "data_preserved": str(root / "data"), "stable_modified": False}


def _ensure_required_tmux(provision) -> dict:
    """Provision required PTY support as part of the standard installer."""
    return provision(approved=True, interactive=False)



def _release_venv_command(uv: str, release: Path) -> list[str]:
    """Prefer an isolated uv-managed Python to a potentially writable system runtime."""
    return [uv, "venv", "--managed-python", "--python", "3.13",
            str(release / ".venv")]


def install(root: Path, with_gui: bool | None = None,
            workspace_requested: Path | None = None, install_tmux: bool = False,
            *, record_dependencies: bool = False) -> dict:
    if record_dependencies:
        try:
            from scripts.dependency_install_observer import DependencyInstallObserver, require_fresh_root
        except ModuleNotFoundError as error:
            if error.name != "scripts":
                raise
            from dependency_install_observer import DependencyInstallObserver, require_fresh_root
        require_fresh_root(root)
    with _lifecycle_lock(root) as locked_root:
        if not record_dependencies:
            return _install_locked(locked_root, with_gui, workspace_requested, install_tmux)
        require_fresh_root(locked_root, locked=True)
        info = paths(locked_root)
        with DependencyInstallObserver(info["data"], info["release"],
                                       SOURCE / "requirements/dev-frozen.txt") as observer:
            result = _install_locked(locked_root, with_gui, workspace_requested, install_tmux,
                                     dependency_observer=observer)
            result["dependency_registry"] = observer.finish()
            return result


def _install_locked(root: Path, with_gui: bool | None = None,
                    workspace_requested: Path | None = None, install_tmux: bool = False,
                    *, dependency_observer=None) -> dict:
    info = paths(root)
    if sys.platform != "darwin":
        raise RuntimeError("Install is supported on macOS only")
    uv = find_uv()
    if not uv:
        raise RuntimeError("uv missing: install uv from https://docs.astral.sh/uv/getting-started/installation/")
    dest = info["release"]
    data = info["data"]
    # Do not modify any Stable or MCP-Dev launchd service.
    info["releases"].mkdir(parents=True, exist_ok=True, mode=0o700)
    data.mkdir(parents=True, exist_ok=True, mode=0o700)
    for name in ("config", "run", "backups", "logs"):
        folder = data / name
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        folder.chmod(0o700)
    for path in (info["releases"], data, data / "run"):
        path.chmod(0o700)
    # User work is not owned by the release or by product data.
    from mac_control.workspace_config import provision as provision_workspace
    workspace_info = provision_workspace(data, root, workspace_requested)
    created = False
    if not dest.exists():
        dest.mkdir(mode=0o700)
        created = True
        try:
            copy_source(dest)
            if dependency_observer is not None:
                dependency_observer.before_venv()
            venv_result = run(_release_venv_command(uv, dest), timeout=180)
            if dependency_observer is not None:
                dependency_observer.after_venv(venv_result)
                dependency_observer.before_pip()
            pip_result = run([uv, "pip", "install", "--python", str(dest / ".venv/bin/python"),
                              "-r", str(dest / "requirements/dev-frozen.txt")], timeout=600)
            if dependency_observer is not None:
                dependency_observer.after_pip(pip_result)
            smoke(dest, data)
        except BaseException:
            shutil.rmtree(dest)
            raise
    else:
        if dependency_observer is not None:
            raise RuntimeError("Dependency recording requires a new release")
        smoke(dest, data)
    gui_status = "skipped"
    flags = data / "feature_flags.json"
    if flags.is_symlink():
        raise RuntimeError("Refusing symlink feature flags")
    old_flags = json.loads(flags.read_text()) if flags.is_file() else {}
    if not isinstance(old_flags, dict):
        raise ValueError("Invalid feature flags")
    preserve_gui = with_gui is False and old_flags.get("native_gui") is True
    if with_gui is not False or preserve_gui:
        try:
            from scripts.build_mac_control_gui import verify_owned
            from scripts.setup_gui_dependency import ensure as ensure_gui
        except ModuleNotFoundError:
            from build_mac_control_gui import verify_owned
            from setup_gui_dependency import ensure as ensure_gui
        existing_gui = verify_owned(info["root"])
        if preserve_gui and not existing_gui:
            raise RuntimeError("Enabled GUI helper is missing; retry with --with-gui to restore it")
        # Reuse the app by default; pinned clipboard binaries belong to every
        # release, including updates preserving a previously enabled helper.
        gui_status = ensure_gui(info["root"], dest, replace=with_gui is True,
                                allow_legacy_refresh=with_gui is not False)["native_gui"]
        old_flags["native_gui"] = True
        temp = flags.with_suffix(".tmp")
        temp.write_text(json.dumps(old_flags, indent=2) + "\n")
        temp.chmod(0o600)
        temp.replace(flags)
        print("GUI helper " + gui_status + ". Owner must grant Accessibility and Screen Recording "
              "in System Settings → Privacy & Security for ~/MacControlDot/apps/MacControlDot.app. "
              "Installation cannot grant TCC permissions; interactive setup starts the helper "
              "and requests owner approval.", file=sys.stderr)
    marker = info["root"] / ".mac-control-dot-installer-owned"
    if marker.is_symlink():
        raise RuntimeError("Unsafe ownership marker")
    if not marker.exists():
        marker.write_text("Mac Control Dot installation; data is not removed by uninstall.\n")
        marker.chmod(0o600)
    _verified_release(info["root"], dest)
    _activate_release_locked(info["root"], dest)
    _install_manager_launcher(info["root"])
    try:
        from scripts.setup_cli_commands import register as register_cli
    except ModuleNotFoundError:
        from setup_cli_commands import register as register_cli
    cli_commands = register_cli(info["root"])
    # CLI status is reported in the localized completion, not a claim that
    # a child process can change its calling Terminal's current PATH.
    # PTY needs tmux; the standard install automatically provisions it.
    try:
        from scripts.setup_tmux_dependency import ensure as ensure_tmux
    except ModuleNotFoundError as exc:
        if exc.name != "scripts":
            raise
        from setup_tmux_dependency import ensure as ensure_tmux
    tmux_status = _ensure_required_tmux(ensure_tmux)
    if not tmux_status["available"]:
        print("Interactive terminal unavailable: " + tmux_status["remedy"],
              file=sys.stderr)
        if tmux_status.get("error_code"):
            print("tmux Homebrew error: " + tmux_status["error_code"],
                  file=sys.stderr)
        if tmux_status.get("stderr_tail"):
            print("Homebrew stderr (redacted):\n" + tmux_status["stderr_tail"],
                  file=sys.stderr)
        elif tmux_status.get("stdout_tail"):
            print("Homebrew output (redacted):\n" + tmux_status["stdout_tail"],
                  file=sys.stderr)
    try:
        cleanup = _release_cleanup_locked(root, dry_run=False)
    except (RuntimeError, OSError) as exc:
        cleanup = {"status": "skipped", "reason": type(exc).__name__}
        print("Release cleanup skipped; installed version remains active.", file=sys.stderr)
    pointer = info["current"]
    gui_installed = gui_status != "skipped" or preserve_gui
    ready = tmux_status["available"] and gui_installed
    return {"status": "installed" if ready else "setup_incomplete",
            "release_cleanup": cleanup,
            "tmux": tmux_status,
            "workspace": workspace_info, "release": str(dest),
            "current": str(pointer), "data": str(data),
            "created_new_release": created,
            "entrypoint": str(pointer / "bin/mac-control-stdio-mcp.sh"),
            "native_gui": gui_status,
            "cli_commands": cli_commands,
            "remote_https_oauth": "EXPERIMENTAL_UNVERIFIED"}



def _install_manager_launcher(root: Path) -> None:
    """Keep only one command launcher outside the immutable release snapshots."""
    target = root / "bin/maccontrol"
    source = SOURCE / "bin/maccontrol"
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if target.is_symlink() or (target.exists() and not target.is_file()):
        raise RuntimeError("Refusing unsafe Mac Control CLI launcher")
    if target.exists() and target.stat().st_uid != os.getuid():
        raise PermissionError("Existing Mac Control CLI is not owner-managed")
    pending = target.with_name(".maccontrol-pending-" + os.urandom(6).hex())
    try:
        shutil.copy2(source, pending)
        pending.chmod(0o700)
        pending.replace(target)
    finally:
        pending.unlink(missing_ok=True)



def _remove_manager_launcher(root: Path) -> None:
    """Remove the bin/maccontrol launcher _install_manager_launcher created.

    Only a regular owner file byte-identical to this installer's launcher is
    removed; anything else is preserved for the owner. The now-empty bin
    directory is removed only when nothing else remains in it.
    """
    bin_dir = root / "bin"
    launcher = bin_dir / "maccontrol"
    try:
        expected = (SOURCE / "bin/maccontrol").read_text(encoding="utf-8")
    except OSError:
        expected = None
    if expected is not None:
        try:
            metadata = launcher.lstat()
            owned = (stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.getuid()
                     and metadata.st_nlink == 1
                     and launcher.read_text(encoding="utf-8") == expected)
        except (OSError, UnicodeError):
            owned = False
        if owned:
            launcher.unlink()
    if (bin_dir.is_dir() and not bin_dir.is_symlink()
            and bin_dir.stat().st_uid == os.getuid() and not any(bin_dir.iterdir())):
        try:
            bin_dir.rmdir()
        except OSError:
            pass


def purge(root: Path) -> dict:
    """Delete a fully owned default installation only, after stopping owned services."""
    root = root.expanduser().absolute()
    if root != DEFAULT_ROOT or root.is_symlink():
        raise RuntimeError("Full deletion allowed only at ~/MacControlDot")
    marker = root / ".mac-control-dot-installer-owned"
    if not marker.is_file() or marker.is_symlink():
        raise RuntimeError("Refusing to purge a directory without installer ownership")
    with _lifecycle_lock(root) as locked_root:
        from mac_control.workspace_config import legacy_has_user_data, resolve as workspace_status
        # Fail before touching any managed dependency if legacy user data may be lost.
        if legacy_has_user_data(locked_root / "data"):
            raise RuntimeError("Legacy user workspace contains projects; migrate them separately before full uninstall")
        saved_workspace = workspace_status(locked_root / "data")["workspace_root"]
        # The public-route guard must pass before uninstalling either service.
        try:
            from scripts.setup_network import assert_public_route_safe_for_uninstall
        except ModuleNotFoundError:
            from setup_network import assert_public_route_safe_for_uninstall
        assert_public_route_safe_for_uninstall(locked_root,
            known_remote_service=_remote_plist_exists())
        # A local Keychain item is outside the installation directory. Full
        # purge requires the existing explicit owner consent plus native OS
        # confirmation for exactly that item. Ordinary uninstall preserves it.
        try:
            from scripts.setup_local_oauth import purge_keychain
        except ModuleNotFoundError:
            from setup_local_oauth import purge_keychain
        local_key_removed = purge_keychain(locked_root)
        result = _uninstall_locked(locked_root)
        shutil.rmtree(locked_root)
    return {"status": "purged", "root": str(root), "local_oauth_key_removed": local_key_removed,
            "user_workspace_preserved": saved_workspace,
            "owned_services_removed": True,
            "releases_removed": result["removed_releases"]}


def status(root: Path) -> dict:
    info = paths(root)
    pointer = info["current"]
    active = pointer.resolve() if pointer.is_symlink() else None
    from mac_control.workspace_config import resolve as workspace_status
    return {"status": "installed" if active and active.is_dir() else "not_installed",
            "workspace": workspace_status(info["data"]),
            "active": str(active) if active else None,
            "expected_release": str(info["release"]),
            "data": str(info["data"]), "remote_https_oauth": "EXPERIMENTAL_UNVERIFIED"}


# src/mac_control requires Python 3.10+ (slots dataclasses in trusted_registry).
# Actions that import mac_control in-process would crash on an older interpreter
# after the root already exists, so re-exec a modern candidate before any of it.
def _candidate_pythons() -> list[str]:
    """Possible 3.10+ interpreters: PATH names, system/Homebrew bins, uv-managed pythons."""
    candidates = []
    for minor in range(10, 15):
        name = "python3." + str(minor)
        found = shutil.which(name)
        if found:
            candidates.append(found)
        for directory in ("/opt/homebrew/bin", "/usr/local/bin"):
            path = Path(directory) / name
            if path.is_file() and os.access(path, os.X_OK):
                candidates.append(str(path))
    managed = Path.home() / ".local/share/uv/python"
    candidates += [str(path) for path in sorted(managed.glob("*/bin/python3"))
                   if path.is_file() and os.access(path, os.X_OK)]
    return candidates


def _is_python_310_plus(candidate: str) -> bool:
    try:
        result = subprocess.run(
            [candidate, "-c",
             "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)"],
            capture_output=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


def _reexec_or_refuse_src_actions(args: argparse.Namespace) -> None:
    """Guard the actions that import mac_control from src on Python < 3.10."""
    if sys.version_info >= (3, 10):
        return
    if not (args.install or args.setup or args.update or args.rollback
            or args.status or args.purge or args.uninstall or args.releases_cleanup):
        return
    for candidate in _candidate_pythons():
        if _is_python_310_plus(candidate):
            try:
                os.execv(candidate, [candidate, str(Path(__file__).resolve()), *sys.argv[1:]])
            except OSError:
                break  # Re-exec impossible; fall through to the actionable refusal.
            return  # Unreachable in production: execv replaces this process.
    found = ".".join(str(part) for part in sys.version_info[:3])
    raise RuntimeError("Mac Control Dot installer requires Python 3.10+ (found " + found
                       + "). Install one of: brew install python@3.13, or uv python install 3.13,"
                         " then re-run.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT,
                        help="Install root; defaults to owner-only MCP Server data directory")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--plan", action="store_true")
    action.add_argument("--status", action="store_true")
    action.add_argument("--install", action="store_true")
    action.add_argument("--setup", action="store_true", help="Resume interactive permissions and ChatGPT connection setup")
    action.add_argument("--update", action="store_true", help="Install new version, preserve previous for rollback")
    action.add_argument("--rollback", action="store_true", help="Restore previous verified release")
    action.add_argument("--uninstall", action="store_true", help="Remove installed binaries only; retain data")
    action.add_argument("--releases-cleanup", action="store_true",
                        help="Preview removable old releases (apply only with --yes)")
    action.add_argument("--purge", action="store_true", help="Delete entire owned ~/MacControlDot after confirmation")
    parser.add_argument("--yes", action="store_true", help="Confirm previously approved full removal")
    action.add_argument("--github-oauth-guide", action="store_true", help="Show GitHub OAuth App registration steps")
    action.add_argument("--setup-github-oauth", action="store_true", help="Owner-guided GitHub OAuth registration and credential setup")
    action.add_argument("--github-oauth-check", action="store_true", help="Validate configured GitHub OAuth without showing credentials")
    action.add_argument("--github-oauth-probe", action="store_true", help="Check public HTTPS OAuth discovery and authentication challenge")
    action.add_argument("--github-oauth-login-test", action="store_true", help="Open GitHub OAuth consent and test real authenticated MCP via browser")
    action.add_argument("--network-diagnose", action="store_true", help="Read-only check of IP and Tailscale status")
    action.add_argument("--network-guide", action="store_true", help="Tailscale Funnel instructions for no public IP")
    action.add_argument("--enable-funnel", action="store_true", help="After owner confirmation, expose authenticated 127.0.0.1:3211 via Funnel")
    parser.add_argument("--public-url", help="Public HTTPS origin, e.g. https://your-mac.example.com")
    parser.add_argument("--network", action="store_true", help="Allow external public IP echo lookups for --network-diagnose")
    parser.add_argument("--github-login", help="GitHub username to authorize (or auto-detect logged-in gh CLI)")
    gui = parser.add_mutually_exclusive_group()
    gui.add_argument("--with-gui", dest="with_gui", action="store_true",
                     help="Explicitly install or replace the owner-managed GUI helper from the pinned release")
    gui.add_argument("--without-gui", dest="with_gui", action="store_false",
                     help="Skip GUI provisioning; preserve any existing helper")
    parser.set_defaults(with_gui=None)
    parser.add_argument("--workspace-root", type=Path,
                        help="Explicit user workspace outside install root (default ~/AgentWorkspace)")
    parser.add_argument("--install-tmux",action="store_true",
                        help="Owner authorizes installing tmux with Homebrew if missing")
    parser.add_argument("--language", choices=("ru", "en"), help="Choose setup language")
    parser.add_argument("--record-dependencies", action="store_true",
                        help="Record non-authorizing dependency evidence for a fresh test installation only")
    args = parser.parse_args()
    if args.record_dependencies and not args.install:
        parser.error("--record-dependencies requires a fresh --install")
    _reexec_or_refuse_src_actions(args)
    selected_language = args.language
    if args.install and sys.stdin.isatty() and selected_language is None:
        try:
            from scripts.setup_language import choose_language
        except ModuleNotFoundError:
            from setup_language import choose_language
        selected_language = choose_language()
    info = paths(args.root)
    if args.setup:
        command = [sys.executable, str(SOURCE / "scripts/guided_setup.py"), "--root", str(info["root"])]
        if args.with_gui is False:
            command.append("--without-gui")
        if selected_language:
            command += ["--language", selected_language]
        return run(command, timeout=None, check=False).returncode
    if args.network_guide or args.network_diagnose or args.enable_funnel:
        choice = ("--guide" if args.network_guide
                  else "--enable-funnel" if args.enable_funnel else "--diagnose")
        command = [sys.executable, str(SOURCE / "scripts/setup_network.py"),
                   "--root", str(info["root"]), choice]
        if args.network and args.network_diagnose:
            command.append("--network")
        if selected_language:
            command += ["--language", selected_language]
        return run(command, timeout=None if args.enable_funnel else 110).returncode
    if args.github_oauth_login_test:
        launcher = info["current"] / ".venv/bin/python"
        if not launcher.is_file():
            raise RuntimeError("Install Mac Control Dot before running OAuth login test")
        return run([str(launcher), str(SOURCE / "scripts/test_github_oauth_login.py"),
                    "--root", str(info["root"])], timeout=None).returncode
    if args.github_oauth_guide or args.setup_github_oauth or args.github_oauth_check or args.github_oauth_probe:
        subcommand = "--guide" if args.github_oauth_guide else (
            "--configure" if args.setup_github_oauth else (
                "--probe" if args.github_oauth_probe else "--check"))
        command = [sys.executable, str(SOURCE / "scripts/setup_github_oauth.py"),
                   "--root", str(info["root"]), subcommand]
        if args.public_url:
            command += ["--public-url", args.public_url]
        if args.github_login:
            command += ["--github-login", args.github_login]
        if selected_language:
            command += ["--language", selected_language]
        return run(command, timeout=None if args.setup_github_oauth else 120).returncode
    if args.plan:
        result = {"status": "plan_only", "root": str(info["root"]),
                  "release": str(info["release"]),
                   "workspace_root": str(args.workspace_root or (info["root"].parent / "AgentWorkspace")),
                  "entrypoint": str(info["current"] / "bin/mac-control-stdio-mcp.sh"),
                  "installs_packages": True, "network_required": True,
                  "existing_stable_modified": False,
                  "native_background_gui": ("skip_preserve_existing" if args.with_gui is False else
                                            "explicit_prebuilt_install" if args.with_gui is True else
                                            "install_if_missing_reuse_owned"),
                  "gui_tcc": "interactive setup requests Accessibility and Screen Recording; owner grants them",
                  "guided_setup": "interactive_after_install; noninteractive installation reports pending steps",
                  "remote_https_oauth": "EXPERIMENTAL_UNVERIFIED"}
    elif args.status:
        result = status(args.root)
    elif args.rollback:
        result = rollback(args.root)
    elif args.releases_cleanup:
        result = releases_cleanup(args.root, dry_run=not args.yes)
    elif args.uninstall:
        result = uninstall(args.root)
    elif args.purge:
        if not args.yes:
            raise RuntimeError("Use --yes only after explicit full-removal confirmation")
        result = purge(args.root)
    else:
        if args.record_dependencies:
            result = install(args.root, args.with_gui, workspace_requested=args.workspace_root,
                             install_tmux=args.install_tmux, record_dependencies=True)
        else:
            result = install(args.root, args.with_gui,
                             workspace_requested=args.workspace_root,
                             install_tmux=args.install_tmux)
    if (args.install or args.update) and isinstance(result.get("cli_commands"), dict):
        try:
            from scripts.setup_cli_commands import guidance
            from scripts.setup_language import detect_language
        except ModuleNotFoundError:
            from setup_cli_commands import guidance
            from setup_language import detect_language
        for line in guidance(info["root"], result["cli_commands"],
                             language=selected_language or detect_language()):
            print(line, file=sys.stderr, flush=True)
    if args.install and result.get("status") == "installed":
        if not sys.stdin.isatty():
            result["guided_setup"] = {"status": "pending_owner_interaction",
                                      "next": ("Run --setup --without-gui in an interactive Terminal"
                                               if args.with_gui is False else
                                               "Run --setup in an interactive Terminal")}
        else:
            print(json.dumps(result, indent=2), flush=True)
            command = [sys.executable, str(SOURCE / "scripts/guided_setup.py"), "--root", str(info["root"])]
            if args.with_gui is False:
                command.append("--without-gui")
            if selected_language:
                command += ["--language", selected_language]
            return run(command, timeout=None, check=False).returncode
    print(json.dumps(result, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, subprocess.CalledProcessError, RuntimeError, ValueError) as error:
        print("Mac Control Dot local installation failed:", str(error), file=sys.stderr)
        sys.exit(1)
