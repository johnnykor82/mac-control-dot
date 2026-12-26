"""Owner-scoped command registration for maccontrol and mclog without sudo."""
from __future__ import annotations

import os
from pathlib import Path
import shlex
import stat

START = "# >>> Mac Control Dot PATH >>>"
END = "# <<< Mac Control Dot PATH <<<"
PROFILE_BLOCK = (
    START + "\n"
    'case ":$PATH:" in *":$HOME/.local/bin:"*) ;; '
    '*) export PATH="$HOME/.local/bin:$PATH";; esac\n'
    + END + "\n"
)


def wrapper(root: Path, command: str) -> str:
    if command not in ("mclog", "maccontrol"):
        raise ValueError("Unknown CLI command")
    target = root / ("current/bin/mclog" if command == "mclog" else "bin/maccontrol")
    return (
        "#!/bin/sh\n"
        "# Managed by Mac Control Dot (CLI registration)\n"
        "exec " + shlex.quote(str(target)) + ' "$@"\n'
    )


def _regular_owner_file(path: Path) -> bool:
    metadata = path.lstat()
    return (
        stat.S_ISREG(metadata.st_mode)
        and metadata.st_uid == os.getuid()
        and metadata.st_nlink == 1
        and not bool(metadata.st_mode & 0o022)
    )


def _owned_wrapper(path: Path, expected: str) -> bool:
    try:
        return (_regular_owner_file(path) and path.stat().st_size <= 4096
                and path.read_text(encoding="utf-8") == expected)
    except (OSError, UnicodeError):
        return False


def _other_path_command(name: str, user_bin: Path, environ: dict,
                        *, standard_paths: bool) -> str | None:
    """Do not shadow an existing executable from another installation.

    The installer's PATH can be smaller than a new macOS login shell's;
    inspect standard system/Homebrew paths as well for a real installation.
    Explicit synthetic environments keep tests deterministic.
    """
    entries = environ.get("PATH", "").split(os.pathsep)
    if standard_paths:
        entries += ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"]
    target = user_bin / name
    for entry in dict.fromkeys(entries):
        candidate = (Path(entry or ".") / name).absolute()
        if candidate == target:
            continue
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def _ensure_wrapper(path: Path, expected: str) -> str:
    if path.exists() or path.is_symlink():
        if not _owned_wrapper(path, expected):
            return "conflict"
        path.chmod(0o700)
        return "already_registered"
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.parent.is_symlink() or path.parent.stat().st_uid != os.getuid():
        return "conflict"
    # Exclusive creation: never overwrite another tool's command.
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags, 0o700)
    except FileExistsError:
        return "conflict"
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(expected)
    return "registered"


def _ensure_profile(user_home: Path, user_bin: Path, environ: dict) -> str:
    # Current PATH is not persistent: an installer subprocess cannot update
    # its caller's shell, and a previous export might disappear next login.
    zdot = environ.get("ZDOTDIR")
    if zdot and Path(zdot).expanduser().absolute() != user_home:
        return "profile_custom_location"
    profile = user_home / ".zprofile"
    if profile.exists() or profile.is_symlink():
        if not _regular_owner_file(profile):
            return "profile_conflict"
        try:
            existing = profile.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            return "profile_conflict"
        if START in existing or END in existing:
            return "already_configured" if PROFILE_BLOCK in existing else "profile_conflict"
    else:
        existing = ""
    suffix = "" if not existing or existing.endswith("\n") else "\n"
    # A normal user's .zprofile is their owned startup script. Never follow a symlink.
    flags = os.O_CREAT | os.O_WRONLY | os.O_APPEND
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    with os.fdopen(os.open(profile, flags, 0o600), "w", encoding="utf-8") as stream:
        stream.write(suffix + PROFILE_BLOCK)
    return "added_to_zprofile"


def _commands(user_bin: Path):
    # Existing keys remain compatible; short_* reports the newly preferred names.
    return (("mclog", user_bin / "mclog-dot", "mclog"),
            ("maccontrol", user_bin / "maccontrol-dot", "maccontrol"),
            ("short_mclog", user_bin / "mclog", "mclog"),
            ("short_maccontrol", user_bin / "maccontrol", "maccontrol"))


def register(root: Path, *, home: Path | None = None,
             environ: dict | None = None) -> dict:
    root = root.expanduser().resolve()
    home = (home or Path.home()).expanduser().resolve()
    user_bin = home / ".local/bin"
    env = os.environ if environ is None else environ
    status = {}
    conflicts = {}
    status["root_mclog"] = _ensure_wrapper(root / "bin/mclog", wrapper(root, "mclog"))
    if user_bin.is_symlink() or (user_bin.exists() and (not user_bin.is_dir()
            or user_bin.stat().st_uid != os.getuid())):
        return {**status, **{key: "conflict" for key, _, _ in _commands(user_bin)},
                "path": "user_bin_conflict", "path_current": False,
                "conflicts": {"user_bin": str(user_bin)}}
    for key, path, command in _commands(user_bin):
        other = _other_path_command(path.name, user_bin, env, standard_paths=environ is None)
        if other is not None:
            status[key] = "conflict"
            conflicts[path.name] = other
            continue
        status[key] = _ensure_wrapper(path, wrapper(root, command))
        if status[key] == "conflict":
            conflicts[path.name] = str(path)
    status["path"] = _ensure_profile(home, user_bin, env)
    status["path_current"] = str(user_bin) in env.get("PATH", "").split(os.pathsep)
    status["conflicts"] = conflicts
    if status["mclog"] == "conflict" and conflicts.get("mclog-dot") == str(user_bin / "mclog-dot"):
        status["mclog_resolution"] = resolve_mclog_conflict(root, home=home)
    return status


def inspect(root: Path, *, home: Path | None = None,
            environ: dict | None = None) -> dict:
    """Read-only check of owned wrappers, conflicting names and shell PATH."""
    root = root.expanduser().resolve()
    home = (home or Path.home()).expanduser().resolve()
    env = os.environ if environ is None else environ
    user_bin = home / ".local/bin"
    status = {"root_mclog": "already_registered" if _owned_wrapper(root / "bin/mclog", wrapper(root, "mclog"))
              and os.access(root / "bin/mclog", os.X_OK) else "missing"}
    conflicts = {}
    status["path_current"] = str(user_bin) in env.get("PATH", "").split(os.pathsep)
    if user_bin.is_symlink() or (user_bin.exists() and (not user_bin.is_dir()
            or user_bin.stat().st_uid != os.getuid())):
        return {**status, **{key: "conflict" for key, _, _ in _commands(user_bin)},
                "path": "user_bin_conflict", "path_current": False,
                "conflicts": {"user_bin": str(user_bin)},
                "current_short_lookup": {"maccontrol": False, "mclog": False}}
    for key, path, command in _commands(user_bin):
        other = _other_path_command(path.name, user_bin, env, standard_paths=environ is None)
        if other is not None:
            status[key] = "conflict"
            conflicts[path.name] = other
        elif _owned_wrapper(path, wrapper(root, command)) and os.access(path, os.X_OK):
            status[key] = "already_registered"
        elif path.exists() or path.is_symlink():
            status[key] = "conflict"
            conflicts[path.name] = str(path)
        else:
            status[key] = "missing"
    status["conflicts"] = conflicts
    profile = home / ".zprofile"
    status["path"] = "missing_profile"
    try:
        zdot = env.get("ZDOTDIR")
        if zdot and Path(zdot).expanduser().absolute() != home:
            status["path"] = "profile_custom_location"
        elif _regular_owner_file(profile) and PROFILE_BLOCK in profile.read_text(encoding="utf-8"):
            status["path"] = "already_configured"
        elif profile.exists() or profile.is_symlink():
            status["path"] = "profile_conflict"
    except (OSError, UnicodeError):
        if profile.exists() or profile.is_symlink():
            status["path"] = "profile_conflict"
    # No other executable in the inspected PATH can conflict with a ready
    # short alias. This is not a claim about custom shell functions.
    status["current_short_lookup"] = {
        cmd: status["path_current"] and status["short_" + cmd] == "already_registered"
        for cmd in ("maccontrol", "mclog")
    }
    return status


def guidance(root: Path, status: dict, *, language: str = "en") -> list[str]:
    """Truthful final instructions; prefer short names only when owned."""
    tr = lambda en, ru: ru if language == "ru" else en
    owned = {"registered", "already_registered"}
    configured = status.get("path") in {"added_to_zprofile", "already_configured"}
    # A custom or conflicting startup file is never silently overwritten.
    short_names = []
    for command in ("maccontrol", "mclog"):
        if status.get("short_" + command) in owned and (configured or status.get("path_current")):
            short_names.append(command)
        elif status.get(command) in owned and (configured or status.get("path_current")):
            short_names.append(command + "-dot")
        else:
            short_names.append(shlex.quote(str(root / "bin" / command)))
    lines = [tr("To manage Mac Control Dot, use: ", "Для управления Mac Control Dot используйте: ") + short_names[0],
             tr("To view activity, use: ", "Для просмотра активности используйте: ") + short_names[1]]
    for cmd, conflict in status.get("conflicts", {}).items():
        lines.append(tr("Command conflict preserved (not overwritten or shadowed): ",
                        "Существующая команда сохранена (не заменена и не перекрыта): ") + cmd + " — " + conflict)
    if configured:
        lines.append(tr("For this already-open Terminal/tmux, run the following command first, or open a new login Terminal:",
                        "Для уже открытого Terminal/tmux сначала выполните эту команду либо откройте новый Terminal:"))
        lines.append('export PATH="$HOME/.local/bin:$PATH"')
        lines.append(tr("Open a NEW Terminal session (or run the export command above in your current one) so the new commands (maccontrol, mclog, maccontrol-dot, mclog-dot) become available.",
                        "Откройте НОВУЮ сессию терминала (либо выполните команду export выше в текущей), чтобы новые команды (maccontrol, mclog, maccontrol-dot, mclog-dot) стали доступны."))
    elif not status.get("path_current"):
        lines.append(tr("The shell startup profile was not configured; use the explicit installed paths above.",
                        "Профиль запуска оболочки не настроен; используйте указанные прямые пути к установленным командам."))
    return lines


def resolve_mclog_conflict(root: Path, *, home: Path | None = None,
                           approved: bool = False) -> dict:
    """Move a legacy launcher only after explicit owner approval."""
    root = root.expanduser().resolve()
    home = (home or Path.home()).expanduser().resolve()
    current = home / ".local/bin/mclog-dot"
    legacy = home / ".local/bin/mclog-dot-legacy"
    expected = wrapper(root, "mclog")
    if not (current.exists() or current.is_symlink()):
        return {"status": "no_conflict", "new": str(current)}
    if current.is_file() and not current.is_symlink():
        if _owned_wrapper(current, expected):
            return {"status": "already_registered", "new": str(current)}
    if not approved:
        return {"status": "approval_required", "old": str(current),
                "preserve_as": str(legacy), "new": str(current)}
    if (legacy.exists() or legacy.is_symlink()
            or current.lstat().st_uid != os.getuid()
            or not (current.is_symlink() or _regular_owner_file(current))):
        return {"status": "conflict", "reason": "unsafe_existing_launcher_or_backup"}
    current.rename(legacy)
    try:
        if _ensure_wrapper(current, expected) != "registered":
            raise RuntimeError("Could not register new mclog")
    except BaseException:
        if not current.exists() and not current.is_symlink():
            legacy.rename(current)
        raise
    return {"status": "migrated", "old": str(legacy), "new": str(current)}


def unregister(root: Path, *, home: Path | None = None) -> dict:
    root = root.expanduser().resolve()
    home = (home or Path.home()).expanduser().resolve()
    status = {}
    user_bin = home / ".local/bin"
    for name, path, command in (*_commands(user_bin), ("root_mclog", root / "bin/mclog", "mclog")):
        if _owned_wrapper(path, wrapper(root, command)):
            path.unlink()
            status[name] = "removed"
        else:
            status[name] = "preserved"
    # The PATH block is shared by this user's local/bin commands, not by
    # one root. Never remove it while another root's wrappers, foreign tools
    # or unverified entries remain, nor when this uninstall did not remove
    # any owned local alias. root/bin/mclog alone is not PATH registration.
    user_bin = home / ".local/bin"
    removed_local = any(status[key] == "removed" for key, _, _ in _commands(user_bin))
    empty_local = False
    if removed_local and user_bin.is_dir() and not user_bin.is_symlink():
        try:
            empty_local = not any(user_bin.iterdir())
        except OSError:
            pass
    profile = home / ".zprofile"
    status["path"] = "preserved"
    if empty_local and profile.is_file() and not profile.is_symlink() and _regular_owner_file(profile):
        content = profile.read_text(encoding="utf-8")
        if PROFILE_BLOCK in content:
            profile.write_text(content.replace(PROFILE_BLOCK, "", 1), encoding="utf-8")
            status["path"] = "removed_from_zprofile"
    return status
