[English](CAPABILITIES.md) · [Русский](CAPABILITIES.ru.md) · [README](../README.md)

# Mac Control capabilities: modules and practical workflows

Mac Control Dot connects an authorized AI assistant to the owner's Mac.
It combines project files, Git, terminal sessions, SSH, native macOS GUI tools,
This guide describes the development branch product, including the conditions under which
its modules become usable. Tool availability does not prove that a dependency,
account login, permission, or external connection has been configured.

For exact arguments, see the [tool reference](TOOLS.md). For installation and
connection, start with the [README](../README.md). For a complete coordinator and

## MCP tool trust metadata and screenshots

When all optional modules are enabled, the catalog has 143 authenticated
remote tools (142 local stdio). Clean installs expose 129 remote / 128 local
tools because seven background-browser and seven background-native operations
are opt-in. Every exposed tool publishes the four MCP behavior hints:
read-only, destructive, idempotent and open-world. A versioned, strict 143-name policy verifies these hints at
registration; authorization and the required per-call audit_context remain
unchanged. Hints describe effects but never grant permission.

The native gui_screenshot operation now encodes a bounded JPEG directly in
memory rather than writing a temporary file. It preserves Screen Recording
authorization and limits each JPEG to 2 MiB. No screenshot bytes are recorded
in Mac Control audit logs. The separate window-capture workflow is unchanged.

## What a normal installation prepares

| Module | Normal installation | Additional owner action or dependency |
|---|---|---|
| Files, Git, diagnostics, maintenance | Shipped with the core server | Configure additional project roots; Git repositories and credentials remain yours. |
| Agent workspace and audit viewer | Created/provisioned automatically | Connect an MCP client; open `mclog` when desired. |
| Terminal and package tools | Tool implementations are included | Enable terminal access explicitly; install Homebrew or tmux where needed. |
| Native GUI helper | Installed or verified and reused by default | Grant Accessibility and Screen Recording in macOS. |
| Remote MCP | Setup tools are included | Owner GitHub OAuth App, trusted public HTTPS, and real client authorization. |
| SSH and downstream MCP connections | Client tools are included | Owner-specific hosts, identities, known hosts, and target configuration. |
| SSH/SFTP file transfers | Upload, download, direct text creation and resumable streaming included in local/authorized remote MCP | Working OpenSSH alias/host, remote Python 3 and SFTP; strict CAS with non-cooperating remote writers is not guaranteed. |

The experimental `background_native` module remains disabled in a normal install.
FR-020 ports historical `background_app_*` into the existing signed
`MacControlDot.app` over its owner-only IPC, rather than requiring a second
native executable or separate TCC authorization. Staged compilation and
unit/security checks are complete, but live owner-TCC E2E, native soak and public
GUI artifact acceptance are still pending. The seven APIs are not yet released.

## One place for agent-created work

The default independent user workspace (not owned by the installer) is:

```text
~/AgentWorkspace
```

It contains `projects`, `scratch`, `scratch/tmp`, `artifacts`, `downloads`, and
`logs` folders. The server's instructions and `workspace_policy` tool tell agents
to put generated projects, clones, tests, downloads, and outputs there.
Additional destinations require specific owner direction or necessary OS setup.
This is a working convention, not an operating-system sandbox.

**Example request:** “Create a research folder in the agent workspace, keep the
source notes separate from the final report, and show me the resulting files.”
The workspace is a useful default for projects you want an agent to own without
mixing temporary artifacts into your Desktop or existing repositories.

## Project files, search, and safe text edits

`project_roots` lists configured roots. The workspace is available as `workspace`;
additional roots come from the owner's `allowed_projects.json` configuration.
`fs_list`, `fs_stat`, `fs_read`, and `fs_search` inspect approved project content.
The text tools have size/output bounds; ordinary text file reads and writes are
limited to 512 KiB. A metadata/media reference does not inline arbitrary binaries.

`fs_write` creates or replaces UTF-8 text, while `fs_replace` changes exactly one
matching span. Existing content requires its current SHA256. This compare-and-swap
check prevents an agent from silently overwriting a file changed since its read.
On a conflict, read the current file, reconcile the intended edit, and retry.
Python text written through these tools is syntax-checked before replacement.

```text
fs_read(project="workspace", path="projects/demo/notes.md")
fs_replace(project="workspace", path="projects/demo/notes.md",
           old="Draft", new="Reviewed", expected_sha256="<hash from read>")
```

The dedicated file API rejects traversal, symlinks, and sensitive/generated paths
such as `.ssh`, `.env*`, `.git`, and `node_modules`. These checks apply to that API;
an enabled shell or GUI has the Mac account's broader access.

## Recovery copies, moves, and deletion

Replacing an existing file through the file tools creates a recovery copy under
`data/backups/fs_recovery`. `fs_restore` restores a selected backup with the
relevant destination checks. `fs_mkdir` and `fs_move` handle project organization.
`fs_trash` requires the expected hash and saves a recoverable file copy before
removal. It is not a general-purpose recursive directory deletion interface.

**Example request:** “Update this configuration using its current hash. Keep the
returned backup identifier in the work report so I can restore the previous file.”
Recovery copies are local and can contain the original private content. They are
not an independent disaster-recovery backup or a guarantee against disk failure.

## Git changes with explicit scope

Git tools inspect status, diffs, history, and branches; create a branch; stage
specific paths; commit; fetch; pull with fast-forward-only behavior; and push.
The selected project root must be the repository root. Staging takes explicit
paths rather than an unrestricted `git add -A` operation.
Git operations disable repository hooks and interactive credential prompting.
Existing remote access and Git identity still need to work for the service user.

**Example request:** “Inspect the approved repository, fix the documented issue,
show the diff and test results, then commit only those changed files.”
Use `git_diff(staged=true)` to review what a commit will contain. A successful
local commit does not establish that a push or a remote CI workflow succeeded.
Arbitrary Git commands remain possible through an explicitly enabled terminal.

## Terminal: one command or an ongoing session

Terminal access is available to authenticated Mac Control without an extra local
policy file. `terminal_capabilities` reports shell and tmux readiness.
A working directory restricts where a command starts, not what the shell can read.

`terminal_exec` runs a bounded noninteractive zsh command and returns captured
output. The persistent session tools open, read, send input to, resize, list, and
close tmux-backed terminals. They are useful for long-running builds and commands
that need several exchanges. Interactive sessions require tmux.
Temporary/cache environment defaults point into the agent workspace.

**Example request:** “Run the approved project's build. If it needs an ongoing
terminal, retain the session and report its current output and exit status.”
A terminal that still exists is not proof that its task is finished. Commands,
including those launched from project scripts, run with the account's privileges.

## Test runners and Homebrew

`project_task` provides runners for Python compilation, pytest, npm tests, and
npm builds. `terminal_exec` handles arbitrary commands.
Project tests and build scripts can themselves execute code and contact networks.

The package tools report Homebrew availability and installed formulae, start a
formula installation, and poll its background job status and log tail.
`package_install` accepts a simple formula name, not an arbitrary installer URL,
cask, tap, or sudo command. Homebrew must already be available.
Installing a formula can execute package installation scripts as the Mac user.

**Example request:** “Check whether tmux is available. If I authorize installation,
install the formula, wait for the package job result, and recheck availability.”
A queued package job is a starting state; inspect `package_job_status` for its end.

## Native OpenSSH, remote commands, and authentication checks

All SSH diagnostics, shell commands, PTY sessions and SFTP operations share
OpenSSH configuration. Existing aliases in `~/.ssh/config`, `Include` files,
SSH Agent identities, `ProxyJump` and `known_hosts` work without registering
the host inside Mac Control. Previously saved profiles are optional and still
supported; they are never necessary to invoke an SSH alias.

`ssh_exec` runs the remote command, `ssh_diagnostic` runs a named read-only
diagnostic, and `ssh_pty_open` creates a persistent tmux session. SSH uses
strict host-key verification and the remote user's effective permissions.
`ssh_auth_diagnostics` and `ssh_identity_inspect` expose metadata, not keys.
No credentials or host inventory are copied into the installer.

## Native macOS GUI and screenshots

The helper exposes displays, windows, Accessibility trees, screenshots, app
opening/focus, mouse actions, scrolling, key presses, text input, and title waits.
These are useful when a desktop application has no suitable API or CLI.
The helper is installed under `~/MacControlDot/apps/MacControlDot.app` by default.
Its normal prebuilt installation does not require compiling Swift locally.

macOS Accessibility and Screen Recording permissions are separate owner grants.
`gui_status` reports permission and helper connectivity information;
If Screen Recording is not granted, the signed GUI helper requests macOS
authorization and opens a separate native Mac Control dialog with **Open Settings**
and **Later**. Choosing Open Settings navigates directly to the Screen Recording /
Screen & System Audio Recording pane. It never bypasses TCC or marks permission
as granted until macOS confirms it. The settings dialog runs in a separate
foreground helper process so the MCP IPC server stays responsive.

`gui_request_permissions` requests the system's permission flow. A prompt may not
appear, and an agent cannot grant TCC permissions on the owner's behalf.
Screen captures and Accessibility content may expose any visible private data.

**Example request:** “Open the document editor, inspect the current window, and
make the requested change. Ask before sending or publishing the document.”
Foreground GUI actions can affect the application the owner is using. Do not
assume that a global key press or typing command is a background operation.

## Downstream MCP connections and local diagnostics

`mcp_targets` lists owner-configured downstream servers. `mcp_bridge_list`,
`mcp_bridge_read`, and `mcp_bridge_call` inspect/call approved local HTTP or stdio
MCP targets. Read calls require a read-only annotation from the downstream tool;
that annotation is a declaration, not independent verification of its behavior.
Media support follows configured target roots and transport bounds.

`system_info`, `machine_health`, `network_listeners`, and `process_snapshot` help
inspect the Mac. `local_http_probe` covers specified local ports, not arbitrary
network scanning. `launchd_status`/`launchd_restart` accept syntactically valid LaunchAgent labels in the current macOS user domain, without a service allowlist. Availability of a diagnostic does not authorize a repair or restart.

## Remote access, maintenance, logs, and lifecycle

Local MCP uses the installed stdio launcher. Remote setup uses an owner-created
GitHub OAuth App and owner verification, with MCP bound to loopback behind public
HTTPS. Choose an owner-managed domain/TLS/reverse proxy or optional Tailscale
Funnel. Funnel publication requires explicit owner confirmation; setup does not
reconfigure the existing VPN or prove inbound HTTPS from an IP-echo result.
See [OAuth](GITHUB_OAUTH_SETUP.md) and [remote access](REMOTE_ACCESS_GUIDE.md).

Maintenance tools inspect diagnostics and service logs, search audit metadata,
read shipped source or workspace files, write only within their defined workspace
scope, and restart the verified owned remote service. `custom_query` and
`custom_command` dispatch shipped handlers with the same feature gates; they do
not load arbitrary new workspace plugins into the running server.

`mclog` is the bundled read-only terminal audit dashboard. Public audit records
contain tool names, times, status, and duration, not arguments or response bodies.
This does not mean all local data is content-free: reports, backups, browser
profiles, terminal output, and package/service logs can contain private material.
See [mclog](MCLOG.md), [security](../SECURITY.md), and [installation contents](INSTALL_CONTENTS.md).

The installer supports plan/install/setup/update/status/rollback/uninstall.
Versioned releases and `current`/`previous` pointers support rollback; user data is
preserved. Updates reuse a verified GUI helper by default to preserve its TCC
check actual results, account access, and permissions before depending on a workflow.

## SSH/SFTP transfer support

Native OpenSSH hosts and aliases support direct MCP text writes, SFTP upload/download and 64-KiB streaming blocks. A configured policy can raise chunk size to 256 KiB and total size to 1 GiB. Transfers stage content outside the destination and verify SHA-256 before publication. Overwrites recheck the destination SHA-256 immediately before atomic rename without remote locks; unrelated writers can still race. A remote Python 3 interpreter is required. See [SSH/SFTP specification](SSH_SFTP_TRANSFER_SPEC.md).

## Independent user workspace (beta.22)

User projects now default to `~/AgentWorkspace/`, separate from installation
and product service data. The location is owner-configurable and applies to
filesystem, Git, terminal, SFTP local paths and agent instructions. Development
uses its own workspace unless configured explicitly. Existing populated legacy
workspace paths are preserved until an approved migration.

Uninstall, full uninstall, update and rollback never delete the external user
workspace. Rollback into a release without workspace awareness is refused.
A dry-run inventory and a non-destructive, SQLite-aware copy tool are provided
for a separately authorized migration. See [migration](WORKSPACE_MIGRATION.md).
