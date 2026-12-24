"""Interactive console-only Tailscale bootstrap for the owner-guided Mac setup.

Never called by --plan/diagnose/ordinary local install. No GUI cask, auth key,
forced reauthentication, route reset, public forwarding or persisted login URLs.
The existing network wizard separately verifies OAuth before PUBLISH.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import pwd
import re
import select
import shutil
import subprocess
import sys
import time
from urllib.parse import parse_qsl, urlsplit

try:
    from .setup_language import text
except ImportError:
    from setup_language import text

CLI_PATHS = ("/opt/homebrew/bin/tailscale", "/usr/local/bin/tailscale")
DAEMON_PATHS = ("/opt/homebrew/bin/tailscaled", "/usr/local/bin/tailscaled")
# Homebrew's modern service label is sh.brew.<formula>; older installations
# use homebrew.mxcl.<formula>. Treat either existing daemon as an ownership
# boundary, never start a second one merely because the old label is absent.
SERVICE_LABELS = ("sh.brew.tailscale", "homebrew.mxcl.tailscale")
SERVICE = "system/homebrew.mxcl.tailscale"  # legacy compatibility constant
LOGIN_TIMEOUT = 300
MAX_JSON_BUFFER = 256 * 1024


def interactive_terminal() -> bool:
    return bool(sys.stdin.isatty() and sys.stdout.isatty())


def _executable(path: str) -> bool:
    return Path(path).is_file() and os.access(path, os.X_OK)


def brew_cli() -> str | None:
    # Standard owner-installed native Homebrew, not an arbitrary PATH script.
    if sys.platform != "darwin":
        return None
    primary = "/opt/homebrew/bin/brew" if os.uname().machine == "arm64" else "/usr/local/bin/brew"
    return primary if _executable(primary) else None


def console_cli() -> str | None:
    return next((p for p in CLI_PATHS if _executable(p)), None)


def _gui_present() -> bool:
    return any(p.exists() or p.is_symlink() for p in
               (Path("/Applications/Tailscale.app"), Path.home() / "Applications/Tailscale.app"))


def existing_installation() -> bool:
    # Refuse a fresh install if *any* known variant, daemon or service state
    # already exists (including an incomplete GUI installation).
    paths = [Path(p) for p in (*CLI_PATHS, *DAEMON_PATHS)]
    paths += [Path("/Library/LaunchDaemons/com.tailscale.tailscaled.plist"),
              Path("/Library/Tailscale/tailscaled.state"), *_formula_service_plists()]
    return bool(_gui_present() or shutil.which("tailscale") or shutil.which("tailscaled")
                or any(p.exists() or p.is_symlink() for p in paths))


def _capture(argv: list[str], timeout: int = 20) -> subprocess.CompletedProcess:
    return subprocess.run(argv, text=True, capture_output=True, timeout=timeout,
                          check=False, env={**os.environ, "TAILSCALE_BE_CLI": "1"})


def _visible(argv: list[str], timeout: int) -> bool:
    # stdin/out/err remain the owner's actual Terminal. Never pass a password,
    # use sudo -S, install a sudoers rule, or run the setup through a pipe.
    result = subprocess.run(argv, timeout=timeout, check=False,
                            env={**os.environ, "TAILSCALE_BE_CLI": "1"})
    return result.returncode == 0


def _formula_service_plists() -> tuple[Path, ...]:
    return tuple(directory / (label + ".plist")
                 for directory in (Path("/Library/LaunchDaemons"),
                                   Path.home() / "Library/LaunchAgents")
                 for label in SERVICE_LABELS)


def _registered_console_services() -> tuple[str, ...]:
    return tuple(label for label in SERVICE_LABELS
                 if _capture(["/bin/launchctl", "print", "system/" + label],
                             timeout=10).returncode == 0)


def _service_registered() -> bool:
    return bool(_registered_console_services())


def _formula_installed(brew: str) -> bool:
    result = _capture([brew, "list", "--versions", "tailscale"], timeout=15)
    return bool(result.returncode == 0 and
                re.fullmatch(r"tailscale(?:\s+[0-9][A-Za-z0-9._+-]*)+\s*", result.stdout))


def _backend_reachable(cli: str) -> bool:
    # status can exit nonzero when logged out; a valid daemon state is readback.
    response = _capture([cli, "status", "--json"], timeout=8)
    try:
        value = json.loads(response.stdout)
    except ValueError:
        return False
    return isinstance(value, dict) and value.get("BackendState") in (
        "NoState", "NeedsLogin", "NeedsMachineAuth", "Stopped", "Starting", "Running")


def _daemon_artifacts_present() -> bool:
    paths = (Path("/Library/LaunchDaemons/com.tailscale.tailscaled.plist"),
             Path("/Library/Tailscale"), *_formula_service_plists())
    return (any(p.exists() or p.is_symlink() for p in paths)
            or _capture(["/usr/bin/pgrep", "-x", "tailscaled"], timeout=5).returncode == 0)


def _start_fresh_console(brew: str, cli: str, *, language: str) -> dict:
    # Refuse to start a second daemon or grant operator rights to a
    # pre-existing account/profile. A later START can resume an incomplete
    # formula install only if it never created a daemon or state.
    if _gui_present() or _service_registered() or _daemon_artifacts_present():
        return {"status": "existing_daemon_preserved"}
    print(text(language, "Starting the new root tailscaled service; enter your macOS admin password locally if prompted.",
               "Запускаю новый системный tailscaled; при запросе введите пароль администратора локально."), flush=True)
    if not _visible(["/usr/bin/sudo", "--preserve-env=HOME", brew, "services", "start", "tailscale"], 120):
        return {"status": "daemon_start_pending_recheck"}
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if _service_registered() and _backend_reachable(cli):
            break
        time.sleep(1)
    else:
        return {"status": "daemon_unverified"}
    user = pwd.getpwuid(os.getuid()).pw_name
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", user) or user == "root":
        return {"status": "operator_identity_unverified"}
    # INSTALL/START consent explicitly covers this normal user's operator
    # rights, only for this freshly started daemon; never change an existing.
    if not _visible(["/usr/bin/sudo", cli, "set", "--operator=" + user], 45):
        return {"status": "operator_setup_pending"}
    if not _backend_reachable(cli):
        return {"status": "daemon_unverified"}
    return {"status": "console_ready_for_login", "cli_path": cli,
            "operator": user, "public_forwarding": False}


def _confirmed_formula_cli(brew: str) -> str | None:
    cli = console_cli()
    if not cli or Path(cli).parent != Path(brew).parent or _gui_present() or not _formula_installed(brew):
        return None
    return cli


def install_console(*, language: str = "ru") -> dict:
    """Fresh console formula + root launchd daemon after explicit INSTALL.

    The caller obtains the owner's approval before invoking this function.
    No existing version is replaced, and no login/public network is initiated.
    A failure is an explicit pending state; never blindly repeat a root action.
    """
    if sys.platform != "darwin" or not interactive_terminal() or os.geteuid() == 0:
        return {"status": "pending_owner_terminal"}
    if existing_installation():
        return {"status": "existing_client_preserved"}
    brew = brew_cli()
    if not brew:
        return {"status": "homebrew_required"}
    try:
        # A manually launched daemon without the normal plist is also a conflict.
        if _service_registered() or _daemon_artifacts_present():
            return {"status": "existing_daemon_preserved"}
        print(text(language, "Installing the Homebrew console formula tailscale (no GUI app)...",
                   "Устанавливаю консольную формулу Homebrew tailscale (без GUI-приложения)..."), flush=True)
        result = subprocess.run([brew, "install", "--formula", "tailscale"],
                                text=True, capture_output=True, timeout=600, check=False,
                                env={**os.environ, "HOMEBREW_NO_AUTO_UPDATE": "1"})
        if result.returncode != 0:
            return {"status": "formula_install_failed"}
        cli = _confirmed_formula_cli(brew)
        if not cli:
            return {"status": "formula_install_unverified"}
        return _start_fresh_console(brew, cli, language=language)
    except (OSError, subprocess.TimeoutExpired):
        return {"status": "bootstrap_interrupted_recheck"}


def resume_console_start(*, language: str = "ru") -> dict:
    """Explicit START after partial formula installation; never restart an old daemon."""
    if sys.platform != "darwin" or not interactive_terminal() or os.geteuid() == 0:
        return {"status": "pending_owner_terminal"}
    brew = brew_cli()
    if not brew:
        return {"status": "homebrew_required"}
    try:
        cli = _confirmed_formula_cli(brew)
        if not cli:
            return {"status": "existing_client_preserved"}
        return _start_fresh_console(brew, cli, language=language)
    except (OSError, subprocess.TimeoutExpired):
        return {"status": "bootstrap_interrupted_recheck"}


def resume_console_operator(*, language: str = "ru") -> dict:
    """Explicit owner OPERATOR recovery for an already started, logged-out formula.
    Never start/restart a daemon, modify a GUI client or an authenticated node.
    Only the caller's separate owner confirmation authorizes this permission change.
    """
    if sys.platform != "darwin" or not interactive_terminal() or os.geteuid() == 0:
        return {"status": "pending_owner_terminal"}
    brew = brew_cli()
    if not brew:
        return {"status": "homebrew_required"}
    try:
        cli = _confirmed_formula_cli(brew)
        labels = _registered_console_services()
        if not cli or len(labels) != 1:
            return {"status": "existing_client_preserved"}
        response = _capture([cli, "status", "--json"], timeout=8)
        try:
            state = json.loads(response.stdout)
        except ValueError:
            return {"status": "daemon_unverified"}
        if not isinstance(state, dict) or state.get("BackendState") not in ("NeedsLogin", "NoState"):
            return {"status": "existing_daemon_preserved"}
        device = state.get("Self")
        if device is not None and not isinstance(device, dict):
            return {"status": "daemon_unverified"}
        # Reject a connected/previously configured node, or malformed IP fields.
        if (state.get("CurrentTailnet") not in (None, {})
                or state.get("TailscaleIPs") not in (None, [])
                or (device or {}).get("TailscaleIPs") not in (None, [])):
            return {"status": "existing_daemon_preserved"}
        user = pwd.getpwuid(os.getuid()).pw_name
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", user) or user == "root":
            return {"status": "operator_identity_unverified"}
        # Recheck exact root service before the only privileged operation.
        if _registered_console_services() != labels:
            return {"status": "daemon_unverified"}
        print(text(language,
                   "Granting this user operator access to the already running, logged-out console daemon; enter your admin password locally if prompted.",
                   "Выдаю текущему пользователю права оператора уже запущенного консольного daemon без входа; при запросе введите пароль администратора локально."), flush=True)
        if not _visible(["/usr/bin/sudo", cli, "set", "--operator=" + user], 45):
            return {"status": "operator_setup_pending"}
        if not _backend_reachable(cli):
            return {"status": "daemon_unverified"}
        return {"status": "console_ready_for_login", "cli_path": cli,
                "operator": user, "public_forwarding": False}
    except (OSError, subprocess.TimeoutExpired):
        return {"status": "bootstrap_interrupted_recheck"}


def _official_login_url(value: object) -> str | None:
    if not isinstance(value, str) or len(value) > 1024 or any(ord(c) < 33 for c in value):
        return None
    try:
        parsed = urlsplit(value)
        if (parsed.scheme != "https" or parsed.netloc != "login.tailscale.com"
                or parsed.username or parsed.password or parsed.query or parsed.fragment):
            return None
    except ValueError:
        return None
    # The official CLI's AuthURL is the one-time owner login link.
    if re.fullmatch(r"/a/[A-Za-z0-9_-]{1,256}", parsed.path):
        return value
    return None


def _json_stream(buffer: str):
    """Consume complete JSON objects; retain only incomplete tail."""
    decoder = json.JSONDecoder()
    objects = []
    rest = buffer.lstrip()
    while rest:
        try:
            value, end = decoder.raw_decode(rest)
        except ValueError:
            break
        if not isinstance(value, dict):
            raise ValueError("unexpected Tailscale JSON message")
        objects.append(value)
        rest = rest[end:].lstrip()
    return objects, rest


def interactive_join(cli: str, *, language: str = "ru", timeout: int = LOGIN_TIMEOUT) -> dict:
    """Request owner login using documented up --json; do not log AuthURL/QR.

    The owner sees a validated link only in their interactive terminal. A
    bounded wait stops just the CLI waiter, not the daemon or a joined VPN.
    Caller independently verifies Running+assigned interface afterwards.
    """
    if not interactive_terminal() or os.geteuid() == 0:
        return {"status": "pending_owner_terminal"}
    if not _executable(cli):
        return {"status": "client_unavailable"}
    if not isinstance(timeout, int) or not 1 <= timeout <= LOGIN_TIMEOUT:
        return {"status": "invalid_timeout"}
    process = None
    buffer = ""
    deadline = time.monotonic() + timeout + 5
    shown = set()
    try:
        process = subprocess.Popen([cli, "up", "--json", "--timeout=" + str(timeout) + "s"],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   stdin=subprocess.DEVNULL,
                                   env={**os.environ, "TAILSCALE_BE_CLI": "1"})
        fd = process.stdout.fileno()
        while time.monotonic() < deadline:
            readable, _, _ = select.select([fd], [], [], min(.5, max(0, deadline - time.monotonic())))
            if not readable:
                if process.poll() is not None:
                    break
                continue
            data = os.read(fd, 8192)
            if not data:
                break
            buffer += data.decode("utf-8", errors="replace")
            if len(buffer) > MAX_JSON_BUFFER:
                return {"status": "malformed_login_output"}
            rows, buffer = _json_stream(buffer)
            for row in rows:
                link = _official_login_url(row.get("AuthURL"))
                if link and link not in shown and len(shown) < 3:
                    print(text(language, "Open this temporary Tailscale sign-in link in your browser (do not share it):",
                               "Откройте эту временную ссылку Tailscale в своём браузере (не пересылайте её):"), flush=True)
                    print(link, flush=True)
                    shown.add(link)
                # Never propagate QR, AuthURL or error detail to report/log.
                if row.get("Error"):
                    return {"status": "login_requires_owner_attention"}
        if process.poll() is None:
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                return {"status": "login_pending_recheck"}
        return {"status": "login_cli_completed" if process.returncode == 0 else "login_pending_recheck"}
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {"status": "login_pending_recheck"}
    except KeyboardInterrupt:
        return {"status": "login_deferred"}
    finally:
        if process is not None:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
            if process.stdout is not None:
                process.stdout.close()


def _official_feature_url(value: str) -> str | None:
    """Exact Tailscale-owned first-time HTTPS/Funnel approval paths."""
    if len(value) > 2048 or any(ord(c) < 33 for c in value):
        return None
    try:
        parsed = urlsplit(value)
        if (parsed.scheme != "https" or parsed.netloc != "login.tailscale.com"
                or parsed.path not in ("/f/funnel", "/f/serve")
                or parsed.username or parsed.password or parsed.fragment):
            return None
        # The CLI can emit a node-bound feature link. No redirect parameter,
        # arbitrary host, path, userinfo, fragment or control characters.
        if parsed.query and not re.fullmatch(r"[A-Za-z0-9._~%=&-]{1,1536}", parsed.query):
            return None
        if parsed.query:
            pairs = parse_qsl(parsed.query, strict_parsing=True, max_num_fields=8)
            if not pairs or any(k not in ("node", "feature", "src") or not v for k, v in pairs):
                return None
        return value
    except ValueError:
        return None


def interactive_funnel(argv: list[str], *, language: str = "ru", timeout: int = 300) -> subprocess.CompletedProcess:
    """Stream only official owner-approval links, not arbitrary CLI output.

    Only called after the existing explicit PUBLISH and OAuth/route guards.
    The caller must reconcile actual routes on every error or timeout.
    """
    if not interactive_terminal() or os.geteuid() == 0:
        raise RuntimeError("Interactive owner terminal required")
    if len(argv) < 4 or argv[1] != "funnel" or "--bg" not in argv or "reset" in argv or "off" in argv:
        raise ValueError("Invalid guarded Funnel publication command")
    if not isinstance(timeout, int) or not 1 <= timeout <= 300:
        raise ValueError("Invalid Funnel timeout")
    process = None
    deadline = time.monotonic() + timeout
    buffer = ""
    seen = set()

    def display(line: str):
        for candidate in re.findall(r"https://[^\s<>\"']+", line):
            link = _official_feature_url(candidate.rstrip(".,)"))
            if link and link not in seen and len(seen) < 4:
                seen.add(link)
                print(text(language, "Tailscale requires owner/admin approval. Open this temporary link locally; the installer is waiting:",
                           "Tailscale требует подтверждение владельца/администратора. Откройте временную ссылку локально; инсталлятор ждёт:"), flush=True)
                print(link, flush=True)

    try:
        process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   stdin=subprocess.DEVNULL,
                                   env={**os.environ, "TAILSCALE_BE_CLI": "1"})
        fd = process.stdout.fileno()
        while time.monotonic() < deadline:
            readable, _, _ = select.select([fd], [], [], min(.5, max(0, deadline - time.monotonic())))
            if not readable:
                if process.poll() is not None:
                    break
                continue
            data = os.read(fd, 8192)
            if not data:
                break
            buffer += data.decode("utf-8", errors="replace")
            if len(buffer) > MAX_JSON_BUFFER:
                raise RuntimeError("Unexpected Funnel CLI output")
            lines = buffer.split("\n")
            buffer = lines.pop()
            for line in lines:
                display(line)
        if buffer:
            display(buffer)
        if process.poll() is None:
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                raise subprocess.TimeoutExpired(argv, timeout) from None
        # Never return the raw display URL or CLI output to a log/JSON receipt.
        return subprocess.CompletedProcess(argv, process.returncode, "", "")
    finally:
        if process is not None:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
            if process.stdout is not None:
                process.stdout.close()
