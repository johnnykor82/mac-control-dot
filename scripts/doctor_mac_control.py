#!/usr/bin/env python3
"""Read-only component diagnostics for an owned Mac Control installation."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
from typing import Callable

REQUIRED_COMPONENTS = (
    "installation", "workspace", "terminal", "pty", "ssh_sftp",
    "mcp_bridge", "gui", "cli", "oauth",
)


def _incomplete(reason: str, remedy: str) -> dict:
    return {"status": "incomplete", "reason": reason, "remedy": remedy}


def combine(components: dict) -> dict:
    """Aggregate a fixed inventory; never silently omit an unknown state."""
    results = {}
    for name in REQUIRED_COMPONENTS:
        item = components.get(name)
        if not isinstance(item, dict) or item.get("status") not in ("ready", "incomplete", "error"):
            item = _incomplete("not_checked", "Run the installed bin/maccontrol doctor after setup")
        results[name] = item
    return {"status": ("READY" if all(x["status"] == "ready" for x in results.values())
                       else "INCOMPLETE"),
            "components": results, "next": "Run the installed bin/maccontrol setup"}


def _probe(action: Callable, remedy: str) -> dict:
    """No exception messages: they may contain OAuth, SSH or browser secrets."""
    try:
        value = action()
        return {"status": "ready"} if value else _incomplete("not_ready", remedy)
    except (OSError, ValueError, RuntimeError, PermissionError):
        return _incomplete("probe_failed", remedy)


def _oauth_acceptance(root: Path) -> bool:
    """True only for a successful browser OAuth test of this exact release."""
    marker = root / "data/oauth-acceptance.json"
    if not marker.is_file() or marker.is_symlink():
        return False
    metadata = marker.stat()
    if metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
        return False
    try:
        data = json.loads(marker.read_text())
        from scripts.setup_oauth import check
        config = check(root)
        valid = (data.get("authenticated_mcp_success") is True
                 and data.get("endpoint") == config["public_url"].rstrip("/") + "/mcp"
                 and data.get("release") == str((root / "current").resolve()))
        if valid and config.get("provider") == "local":
            from scripts.setup_local_oauth import open_local
            _, _, store = open_local(root, probe=False)
            return data.get("provider") == "local" and any(
                grant["id"] == data.get("grant") and grant["last_seen"] is not None
                for grant in store.active_grants())
        return bool(valid and data.get("provider", "github") == "github")
    except (OSError, ValueError, RuntimeError, KeyError):
        return False


def collect(root: Path) -> dict:
    """Gather only safe facts; never mutate remote services, system TCC or OAuth."""
    root = Path(root).expanduser().resolve()
    data = root / "data"
    release = root / "current"
    results = {}
    results["installation"] = _probe(
        lambda: (root / ".mac-control-dot-installer-owned").is_file()
        and release.is_symlink() and release.resolve().is_dir(),
        "Install or repair the owned Mac Control release")
    results["workspace"] = _probe(
        lambda: (root.parent / "AgentWorkspace").is_dir()
        or (data / "workspace.json").is_file(),
        "Configure the agent workspace")
    results["terminal"] = _probe(lambda: shutil.which("zsh") is not None,
                                 "Install the macOS zsh shell")
    from mac_control.tmux_runtime import locate as locate_tmux
    results["pty"] = _probe(lambda: locate_tmux() is not None,
                            "Run brew install tmux")
    results["ssh_sftp"] = _probe(lambda: Path("/usr/bin/ssh").is_file()
                                and Path("/usr/bin/sftp").is_file(),
                                "Restore OpenSSH system binaries")
    results["mcp_bridge"] = _probe(
        lambda: (release / "src/mac_control/legacy_handlers/mcp_bridge_ops.py").is_file(),
        "Repair MCP Bridge module (external MCP servers are optional)")
    try:
        from scripts import guided_setup
        gui = guided_setup._gui_call(root, "status")
        results["gui"] = ({"status": "ready"} if gui.get("accessibility_trusted")
                          and gui.get("screen_capture_trusted")
                          else _incomplete("macos_tcc_missing",
                                           "Grant Accessibility and Screen Recording in System Settings"))
    except (OSError, RuntimeError, ValueError):
        results["gui"] = _incomplete("gui_helper_unavailable",
                                     "Run the installed bin/maccontrol setup to install and authorize the GUI")
    from scripts.setup_cli_commands import inspect as inspect_cli, guidance as cli_guidance
    try:
        cli = inspect_cli(root)
        ready = all(cli.get("short_" + name) == "already_registered" for name in ("maccontrol", "mclog")) and (
            cli["path"] == "already_configured" or cli["path_current"])
        results["cli"] = ({"status": "ready"} if ready else
                          _incomplete("short_commands_or_path_incomplete",
                                      "Resolve command conflicts or use the verified installed CLI paths"))
        results["cli"]["registration"] = cli
        results["cli"]["commands"] = cli_guidance(root, cli)
    except (OSError, ValueError, RuntimeError):
        results["cli"] = _incomplete("probe_failed", "Use the installed bin/maccontrol and bin/mclog directly")
    # Metadata alone does not prove an authenticated OAuth browser login.
    # E9 acceptance explicitly verifies OAuth and records the result.
    results["oauth"] = ({"status": "ready"} if _oauth_acceptance(root)
                        else _incomplete("interactive_oauth_test_pending",
                                         "Complete local OAuth in ChatGPT and call get_profile, or run --github-oauth-login-test for legacy GitHub"))
    return combine(results)
