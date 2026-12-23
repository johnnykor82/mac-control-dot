"""Incremental preview of *existing* Mac Control operations.

Only audited, read-only filesystem/Git operations are enabled until the
untrusted-input and write-path integration gates are complete. This is a
static deployment feature set, not a second approval policy/command catalog.
"""
from __future__ import annotations

from .legacy_adapter import inspect_existing_handlers
from .argument_guidance import guided_handler
from .runtime_paths import DATA_ROOT
from .workspace_policy import short_instruction as workspace_short_instruction
import os
import json
from pathlib import Path

READ_ONLY_PREVIEW_OPERATIONS = frozenset({
    "project_roots",
    "fs_list",
    "fs_stat",
    "fs_read",
    "fs_search",
    "git_status",
    "git_diff",
    "git_history",
    "git_branches",
    "machine_health",
    "network_listeners",
    "package_capabilities",
    "package_installed",
    "mcp_targets",
    "ssh_targets",
    "terminal_capabilities",
    "gui_status",
    "gui_displays",
})


# Sensitive GUI introspection and screenshots are stdio-only, not served
# from the unauthenticated loopback HTTP preview.
LOCAL_GUI_READ_OPERATIONS = frozenset({
    "gui_windows", "gui_tree", "gui_screenshot", "gui_wait_title",
})

# PTY session inspection is not available over the unattended HTTP preview.
LOCAL_TERMINAL_READ_OPERATIONS = frozenset({
    "terminal_read", "terminal_list",
})

LOCAL_BRIDGE_READ_OPERATIONS = frozenset({
    "mcp_bridge_list", "mcp_bridge_read",
})

# All current Stable operations are available over LOCAL, explicitly configured Dev stdio.
# HTTP preview remains strictly read-only; removed legacy commands are excluded.
LOCAL_MUTATION_OPERATIONS = frozenset({
    'fs_mkdir',
    'fs_move',
    'fs_replace',
    'fs_restore',
    'fs_trash',
    'fs_write',
    'git_commit',
    'git_create_branch',
    'git_fetch',
    'git_pull_ff',
    'git_push',
    'git_stage',
    'gui_focus',
    'gui_mouse',
    'gui_open_app',
    'gui_press',
    'gui_request_permissions',
    'gui_scroll',
    'gui_type',
    'launchd_restart',
    'mcp_bridge_call',
    'package_install',
    'project_task',
    'ssh_upload',
    'ssh_download',
    'ssh_write_text',
    'ssh_transfer_begin',
    'ssh_transfer_chunk',
    'ssh_transfer_finish',
    'ssh_transfer_cancel',
    'ssh_exec',
    'ssh_open',
    'ssh_profile_approve_alias',
    'ssh_profile_register',
    'ssh_pty_open',
    'terminal_close',
    'terminal_exec',
    'terminal_open',
    'terminal_resize',
    'terminal_send',
    'ssh_diagnostic',
})

LOCAL_COMPAT_READ_OPERATIONS = frozenset({
    'launchd_status',
    'local_http_probe',
    'package_job_status',
    'ssh_auth_diagnostics',
    'ssh_identity_inspect',
    'ssh_profile_inventory',
})

def operation_enabled(name: str) -> bool:
    """Expose shipped tools; report missing dependencies on invocation.

    feature_flags.json describes installation state, not a hidden second
    authorization mechanism. Actual GUI handlers retain
    their component availability checks.
    """
    from .tool_annotation_policy import TOOL_ANNOTATIONS
    return name in TOOL_ANNOTATIONS


def register_preview_operations(mcp, *, include_mutations: bool = False) -> None:
    registry = inspect_existing_handlers()
    for name in sorted(READ_ONLY_PREVIEW_OPERATIONS):
        if not operation_enabled(name):
            continue
        found = registry[name]
        if not found.read_only:
            raise RuntimeError("Write operation in HTTP preview: " + name)
        mcp.tool(name=name, annotations={
                                            'readOnlyHint': True,
                                            'destructiveHint': False,
                                            'idempotentHint': True,
                                            'openWorldHint': False,
                                        })(guided_handler(name, found.handler))
    if not include_mutations:
        return
    exposed = set(READ_ONLY_PREVIEW_OPERATIONS)
    for name in sorted(set(registry) - exposed):
        if not operation_enabled(name):
            continue
        found = registry[name]
        desc = (found.handler.__doc__ or name).strip()
        if not found.read_only:
            desc += "\n\n" + workspace_short_instruction()
        mcp.tool(name=name, description=desc, annotations={
                                                              'readOnlyHint': found.read_only,
                                                              'destructiveHint': not found.read_only,
                                                              'idempotentHint': found.read_only,
                                                              'openWorldHint': False,
                                                          })(guided_handler(name, found.handler))
    if set(registry) != (READ_ONLY_PREVIEW_OPERATIONS | LOCAL_MUTATION_OPERATIONS |
                         LOCAL_COMPAT_READ_OPERATIONS | LOCAL_GUI_READ_OPERATIONS |
                         LOCAL_TERMINAL_READ_OPERATIONS | LOCAL_BRIDGE_READ_OPERATIONS):
        raise RuntimeError("Dev parity inventory drift")
