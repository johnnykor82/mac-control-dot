# Mac Control tool catalog

[Русская версия](TOOLS.ru.md) · [Installation](../README.md) · [Agent workspace convention](../AGENT_WORKSPACE_POLICY.md)


The catalog describes the available product surface, not a promise that every tool works immediately after installation. Installed feature flags, local configuration, dependency availability, macOS permissions, and the selected MCP connection determine which tools are advertised and usable. The full 101-tool count (98 retained plus three HTTPS import tools) includes all seven optional native-background tools and the authenticated-only profile tool.

## How to read the catalog

**R** means the tool declares `readOnlyHint=true`; **W** means it can change state and declares `readOnlyHint=false`. These are MCP hints, not a separate authorization system. An R tool can still contact a service or read private information. Use both kinds only within the owner's requested scope.

The input column gives representative named arguments, not a complete JSON schema. Omitted optional arguments use their defaults; the connected server supplies the authoritative schema. Names such as `returned_session_token`, `current_sha256`, `event_id`, and `submission_token` mean values returned by earlier calls. Never paste real credentials or task capabilities into documentation or logs.

AgentWorkspace is the MANDATORY default. Any read, write or command path outside it requires explicit owner consent for THAT specific task. Pass authorized external absolute directories directly without a persistent root allowlist. Audit metadata alone is not permission. macOS rights, SHA/CAS and symlink checks remain.


**Workspace management (CLI, not an MCP tool):** `maccontrol-dot workspace status`,
`maccontrol-dot workspace set /path`, `maccontrol-dot workspace inventory --from OLD`,
`maccontrol-dot workspace migrate --from OLD --name old-server` (dry-run), and
`--execute --yes` for an explicitly authorized non-destructive copy. These
commands never relocate user projects as part of an update/rollback/uninstall.
See [migration](WORKSPACE_MIGRATION.md).

## Workspace orientation — 2 tools

These calls explain the environment before an assistant creates files or chooses a module. They do not install dependencies or change macOS permissions.

| Tool | Mode | Purpose | Typical inputs / next step |
| --- | --- | --- | --- |
| `system_info` | R | Report non-sensitive operating-system and Python version information. | No arguments. |
| `workspace_policy` | R | Return the default agent work directory, suggested subdirectories, and rules for writes elsewhere. | No arguments; consult before creating files. |

## Approved project files — 11 tools

Use project="workspace" by default. For specifically owner-approved external tasks, pass an existing absolute directory directly as project. No allowed_projects.json registration required; traversal, symlinks and integrity checks remain.

| Tool | Mode | Purpose | Typical inputs / next step |
| --- | --- | --- | --- |
| `project_roots` | R | Default AgentWorkspace; authorized absolute project roots need no registration | No arguments; select an advertised alias. |
| `fs_list` | R | List permitted files and directories under one project root. | `project="workspace", path="projects", limit=100` |
| `fs_stat` | R | Inspect size, modification time, mode and available hash; optionally return an approved media-file reference. | `project="workspace", path="artifacts/report.txt"` |
| `fs_read` | R | Read numbered UTF-8 lines and obtain the file's SHA256. | `project="workspace", path="artifacts/report.txt", start_line=1, max_lines=100` |
| `fs_search` | R | Find a literal substring in a bounded scan of permitted UTF-8 files. | `project="workspace", pattern="TODO", path="projects"` |
| `fs_write` | W | Create text, or atomically replace an existing file after checking its SHA256. Python source receives a syntax check. | `project="workspace", path="artifacts/note.txt", content="Review notes"`; add `expected_sha256=current_sha256` when replacing. |
| `fs_replace` | W | Replace exactly one occurrence of a text span, with a required current SHA256. | `project="workspace", path="artifacts/note.txt", old="Review", new="Final", expected_sha256=current_sha256` |
| `fs_mkdir` | W | Create a directory inside an approved project. | `project="workspace", path="artifacts"` |
| `fs_move` | W | Move a permitted file or directory inside the same project without overwrite. | `project="workspace", source="scratch/note.txt", destination="artifacts/note.txt"` |
| `fs_trash` | W | Move a file or directory into private recoverable backup storage with SHA256 CAS. | `project="workspace", path="scratch/old.txt", expected_sha256=current_sha256` |
| `fs_restore` | W | Restore a saved file or directory backup without overwriting an existing directory. | `project="workspace", path="artifacts/note.txt", backup_id=returned_backup_id, expected_sha256=current_sha256` |

## Git repositories — 10 tools

The selected project alias must point to the repository root itself. For example, an owner can approve alias `repo` for a repository under `workspace/projects`. Git tools disable hooks and return bounded output; remote operations still require valid Git credentials and network access. They do not initialize a repository or silently authorize publication.

| Tool | Mode | Purpose | Typical inputs / next step |
| --- | --- | --- | --- |
| `git_status` | R | Show the current branch and changed/untracked files. | `project="repo"` |
| `git_diff` | R | Read unstaged or staged changes, optionally for one permitted file. | `project="repo", path="README.md", staged=false` |
| `git_history` | R | Read recent local commits without contacting a remote. | `project="repo", count=12` |
| `git_branches` | R | List local branches and their commit references. | `project="repo"` |
| `git_stage` | W | Stage explicit files without a 20-path cap, bounded argv bytes | `project="repo", paths=["README.md"]` |
| `git_commit` | W | Commit already staged changes; hooks and commit signing are disabled by this operation. | `project="repo", message="Document setup"` |
| `git_create_branch` | W | Create a local branch without switching to it. | `project="repo", name="docs-update"` |
| `git_fetch` | W | Fetch from owner-authorized remote, origin by default | `project="repo"` |
| `git_pull_ff` | W | Fast-forward from an authorized remote, never force | `project="repo"` |
| `git_push` | W | Push to an owner-authorized remote, never force by default | `project="repo"`; use only when the owner requested publication. |

## Machine diagnostics and project jobs — 6 tools

Machine diagnostics need no ChatGPT browser login. `project_task` may execute repository test/build code. Service inspection and explicit restart accept any syntactically valid current-user LaunchAgent label without a local label allowlist. Use `mcp_diagnostics` and `restart_server` for Mac Control itself.

| Tool | Mode | Purpose | Typical inputs / next step |
| --- | --- | --- | --- |
| `machine_health` | R | Report disk capacity, uptime and memory pressure. | No arguments. |
| `network_listeners` | R | List listening TCP processes and ports without making network requests. | `limit=50` |
| `local_http_probe` | R | Probe any loopback TCP port 1-65535 with GET/HEAD, no redirects | `port=8000, path="/health", method="GET"` |
| `project_task` | W | Any shell-free argv command in task-approved project or legacy test shortcut | `project="workspace", task="python_compile", path="projects/demo/main.py"` |

## Local shell and persistent terminals — 8 tools

Shell access is available through authenticated Mac Control without additional local policy. Noninteractive commands run as the service user; choosing a project is a working-directory choice, not a sandbox. Interactive sessions require `tmux`. Commands and keystrokes can have broad effects, so supply them only for the owner's authorized task.

| Tool | Mode | Purpose | Typical inputs / next step |
| --- | --- | --- | --- |
| `terminal_capabilities` | R | Inspect shell availability and interactive-session prerequisites. | No arguments. |
| `terminal_exec` | W | Run a noninteractive zsh command, max 8000 characters. For a longer command within the same already authorized task, use the existing fs_write tool to save a script under project=workspace and path=projects/<script>.py, then run a short terminal_exec. No additional permission is required for the same task/scope. Input-length validation is not a policy denial; never use this fallback to bypass an actual authorization/security refusal. | `command="pwd", project="workspace", timeout_seconds=25` |
| `terminal_open` | W | Create a persistent tmux terminal and return its session ID. | `project="workspace", width=120, height=36` |
| `terminal_list` | R | List active managed terminal sessions. | No arguments. |
| `terminal_read` | R | Read a managed terminal's screen and recent scrollback. | `session=returned_session_id, lines=100` |
| `terminal_send` | W | Send literal text or a supported key to a managed terminal. | `session=returned_session_id, text="pwd", key="Enter"` |
| `terminal_resize` | W | Change a managed terminal's character dimensions. | `session=returned_session_id, width=140, height=40` |
| `terminal_close` | W | Terminate one explicitly identified managed terminal. | `session=returned_session_id` |

## Package support — 4 tools

Homebrew formula/cask/tap supported. Installation requires permission for the concrete task and may run upstream scripts. Other package managers are accessible through an already-authorized terminal_exec. Installation jobs are asynchronous.

| Tool | Mode | Purpose | Typical inputs / next step |
| --- | --- | --- | --- |
| `package_capabilities` | R | Check Homebrew and tmux availability. | No arguments. |
| `package_installed` | R | Query Homebrew formula, cask or tap | `formula="tmux"` |
| `package_install` | W | Install Homebrew formula/cask/tap with owner's specific task authorization | `formula="tmux"`; retain the returned job ID. |
| `package_job_status` | R | Read a package job's state, bounded log tail and available exit code. | `job_id=returned_job_id` |

## SSH hosts and remote work — 17 tools

Any owner-approved SSH host and OS-readable client private key can be used without alias registration. Server authentication is independent: OpenSSH accept-new on first contact and rejection of changed known keys. No passwords or private keys are exposed.

| Tool | Mode | Purpose | Typical inputs / next step |
| --- | --- | --- | --- |
| `ssh_targets` | R | List saved optional host shortcuts and diagnostic shortcuts; direct hosts and arbitrary owner-task SSH commands are supported. | No arguments. |
| `ssh_profile_inventory` | R | Inspect SSH config aliases and approved profile metadata. | No arguments. |
| `ssh_identity_inspect` | R | Read local SSH file/account/agent metadata without a subprocess by default; optionally inspect an approved host's effective settings without connecting. | No arguments for local metadata; optional `host="demo"` must name an approved diagnostic host. |
| `ssh_auth_diagnostics` | R | Diagnose SSH identity/agent availability. | No arguments. |
| `ssh_profile_approve_alias` | W | Approve an existing SSH config alias for later use. | `name="demo"` after the owner configures that alias. |
| `ssh_profile_register` | W | Register a host profile; this does not establish host trust or create a working key. | `name="demo", host="server.example", user="operator", port=22` |
| `ssh_diagnostic` | W | Any authorized SSH command; remote mutation is possible | `host="demo", command="uptime"` |
| `ssh_exec` | W | Any task-approved remote host and OS-readable identity_file | `host="demo", command="pwd", timeout_seconds=30` |
| `ssh_open` | W | Direct authorized SSH host; no alias registration required | `host="demo"`; then use the terminal tools. |
| `ssh_pty_open` | W | Interactive SSH to any authorized host with optional identity_file | `host="demo"`; retain the returned terminal session ID. |

| `ssh_upload` | W | Upload a Mac workspace file using SFTP, verify SHA-256 and publish without partial destination. | `host="demo", local_path="projects/app.py", remote_path="/home/user/app.py"` |
| `ssh_download` | W | Download from remote host to approved Mac project/workspace, with SHA-256 verification. | `host="demo", remote_path="/home/user/result.csv", local_path="downloads/result.csv"` |
| `ssh_write_text` | W | Send MCP-supplied UTF-8 text (up to 512 KiB) through SFTP with no heredoc/ssh_exec. | `host="demo", remote_path="/home/user/script.py", content="print(42)\n"` |
| `ssh_transfer_begin` | W | Begin or resume streaming upload/download; get transfer ID and offset. | `direction="upload", host="demo", remote_path="/home/user/large.bin", total_size=104857600` |
| `ssh_transfer_chunk` | W | Send up to 64 KiB base64-encoded MCP JSON blocks (with SHA-256) or read download blocks. | `transfer_id=returned_transfer_id, offset=0, chunk_index=0, data_base64="...", chunk_sha256="..."` |
| `ssh_transfer_finish` | W | Verify final SHA-256 and atomically publish. | `transfer_id=returned_transfer_id, expected_sha256=full_sha256` |
| `ssh_transfer_cancel` | W | Cancel and clean owned staging files. | `transfer_id=returned_transfer_id` |


The ssh_exec command parameter supports up to **65536 UTF-8 bytes** (including multiline
commands and heredocs). Empty, invalid or oversized arguments fail **before SSH**
with a specific error and an actionable alternative rather than the ambiguous
"Invalid remote command". For larger generated source files, prefer ssh_write_text
(up to 512 KiB) and then a short ssh_exec to run tests or compile.

SFTP uses the standard OpenSSH configuration and aliases directly, like `ssh_exec`; no Mac Control host registration is needed. Previously saved profiles remain optional. A remote Python 3 is required for hash verification and atomic commit. File bytes use SFTP; base64 applies only to binary chunks inside MCP JSON. For generated source files use `ssh_write_text`, never large `ssh_exec` heredocs. `expected_remote_sha256` is rechecked immediately before atomic rename, without remote locking; unrelated writers can still race. Local downloads stay within approved projects; remote destination permissions come from the SSH user. See [SFTP design](SSH_SFTP_TRANSFER_SPEC.md).

## Native macOS app and desktop control — 13 tools


| Tool | Mode | Purpose | Typical inputs / next step |
| --- | --- | --- | --- |
| `gui_status` | R | Inspect permissions, the active app and display information. | No arguments. |
| `gui_displays` | R | List display IDs, global coordinates and pixel dimensions. | No arguments; use the actual display geometry. |
| `gui_windows` | R | List onscreen windows, app names and coordinates. | No arguments. |
| `gui_tree` | R | Read a bounded Accessibility tree for the active app or a specific process. | `pid=0, max_depth=4, max_nodes=120` |
| `gui_screenshot` | R | Capture a display as a reduced JPEG image. | `display_id=0, max_width=1200` |
| `gui_wait_title` | R | Wait briefly for an Accessibility element with an exact requested title. | `title="Save", timeout_seconds=8` |
| `gui_request_permissions` | W | Ask macOS to show the supported privacy-permission prompts. | No arguments; the owner grants permissions in macOS. |
| `gui_open_app` | W | Launch an installed app by name. | `name="TextEdit"` |
| `gui_focus` | W | Activate an already running app by exact bundle ID. | `bundle_id="com.apple.TextEdit"` |
| `gui_mouse` | W | Move, click, double-click, right-click or drag in global screen coordinates. | `action="left_click", x=observed_x, y=observed_y` after inspecting the screen. |
| `gui_press` | W | Press a supported key with optional keyboard modifiers. | `key="s", modifiers=["cmd"]` |
| `gui_type` | W | Unicode paste up to 32768 chars / 128 KiB with clipboard restore | `text="Draft notes"` after identifying the destination. |
| `gui_scroll` | W | Scroll at the current pointer location. | `dx=0, dy=3` |

## Downstream MCP services — 4 tools

Mac Control discovers MCP connections from Claude Desktop, Claude CLI, Cursor and VS Code. Connect directly by HTTP(S) URL or one-off stdio `target_spec`; `mcp_targets.json` remains optional. Each server has its own authentication and tool schema. Read discovery first; a tool can be called through the read wrapper only if the downstream metadata explicitly marks it read-only. Optional media arguments use the configured, scoped media mechanism rather than arbitrary file access.

| Tool | Mode | Purpose | Typical inputs / next step |
| --- | --- | --- | --- |
| `mcp_targets` | R | List discovered MCP connections and transport types without credentials. | No arguments. |
| `mcp_bridge_list` | R | Discover tool names and schemas by URL, existing name or stdio spec. | `target="https://server.example/mcp"` or `target_spec={"type":"stdio",...}`. |
| `mcp_bridge_read` | R | Invoke a downstream tool explicitly declared read-only. | `target="demo", tool=discovered_read_tool, arguments={}` |
| `mcp_bridge_call` | W | Invoke an approved downstream tool through the write-capable wrapper. | `target="demo", tool=discovered_tool, arguments=validated_arguments` |

## Maintenance, logs and compatibility dispatch

These tools are offered on the full local/authorized remote server, not the restricted read-only HTTP preview. Maintenance text reads/writes have a 256 KiB limit. The file alias writes only inside workspace; approved shipped source is read-only. There is no editable executable extension/plugin hot-reload system. Audit responses expose invocation metadata rather than prompts, tool arguments or answers; service logs are scrubbed diagnostic tails.

Approved source reads are `scripts/dev_mcp_server.py`, `scripts/setup_remote_service.py`, `src/mac_control/maintenance_ops.py` and `src/mac_control/audit_middleware.py`. Log reads are bounded to 8 MiB per file; audit search scans at most 50,000 lines and follows the audit's seven-day retention. Compatibility dispatch accepts at most 128 KiB of JSON arguments and cannot add new executable handlers from workspace.

| Tool | Mode | Purpose | Typical inputs / next step |
| --- | --- | --- | --- |
| `audit_tail` | R | Read the latest valid metadata-only tool audit events. | `limit=20` |
| `audit_search` | R | Search retained audit metadata by tool, status and literal text, with bounded scanning. | `tool="fs_write", status="exception", limit=30` |
| `list_workspace` | R | List default workspace or authorized absolute directory | `path="workspace/artifacts", limit=100` |
| `process_snapshot` | R | All process executable names and CPU/memory without command args | `limit=40` |
| `read_service_log` | R | Scrubbed log tail by alias or owner-authorized absolute path | `name="stderr", lines=25`; allowed names: stdout, stderr, restart. |
| `mcp_diagnostics` | R | Own MCP state and optionally task-approved log_paths | No arguments. |
| `read_file` | R | Task-approved OS-readable text file; default AgentWorkspace | `path="workspace/artifacts/note.txt"` |
| `write_file` | W | Authorized file write with CAS/SHA and backup; default workspace | `path="workspace/artifacts/note.txt", content="Revised note", expected_sha256=current_sha256` |
| `self_update_start` | W | Verified independent Dot release update with rollback. | No arguments |
| `self_update_status` | R | Read persisted progress; `worker_missing` means the external watchdog vanished. | No arguments |
| `restart_server` | W | Schedule a delayed restart of this installation's verified, loaded remote LaunchAgent. | No arguments; `restart_scheduled` does not prove the restart succeeded. |
| `custom_query` | R | Call an enabled frozen shipped read-only operation, or list the operation catalog. | `operation="help"`; then `operation="fs_list", arguments={"project":"workspace","path":"."}` |
| `custom_command` | W | Call an enabled frozen shipped operation through JSON arguments and the same feature gates. | `operation="fs_mkdir", arguments={"project":"workspace","path":"artifacts"}` |

## Choosing the right workflow

For document/code work, use the filesystem and Git families, then a project test/build when requested. Use a terminal only when structured tools do not cover the task and shell access is authorized. For another machine, inspect OpenSSH aliases and diagnostics before remote commands.


When an operation reports an uncertain outcome, inspect its durable request/job/event state before repeating a modifying action. SHA256 conflicts require rereading and reconciling the current file. A missing feature, target alias, permission or login requires that prerequisite to be completed; registering a tool name does not bypass it.

## Guided argument errors / Понятные ошибки аргументов

See [error handling and recovery](TOOL_ARGUMENT_ERRORS.md): validation vs runtime failures, safe alternatives, and unchanged policy enforcement.

## Exact supported inventory / Точный список поддерживаемых инструментов

All 98 names; the server supplies authoritative JSON schemas and optional features depend on mode/permissions. Each operation requires `audit_context`, apart from the OpenAI profile tool `get_profile`, which accepts an empty argument object per the OpenAI profile contract.

| Tool | Read only | Required arguments (apart from audit_context) |
|---|---|---|
| `audit_search` | True | — |
| `audit_tail` | True | — |
| `background_app_action` | False | session_token, window_ref, element_path, expected_role, expected_title, action |
| `background_app_capture` | True | session_token, window_ref |
| `background_app_close` | False | session_token |
| `background_app_create` | False | bundle_id |
| `background_app_elements` | True | session_token, window_ref |
| `background_app_list` | True | — |
| `background_app_windows` | True | session_token |
| `chat_marker_issue` | True | — |
| `custom_command` | False | operation |
| `custom_query` | True | — |
| `file_link` | False | path |
| `fs_list` | True | — |
| `fs_mkdir` | False | project, path |
| `fs_move` | False | project, source, destination |
| `fs_read` | True | project, path |
| `fs_replace` | False | project, path, old, new, expected_sha256 |
| `fs_restore` | False | project, path, backup_id |
| `fs_search` | True | project, pattern |
| `fs_stat` | True | project, path |
| `fs_trash` | False | project, path, expected_sha256 |
| `fs_write` | False | project, path, content |
| `get_profile` | True | — (no `audit_context`; empty object per OpenAI profile contract) |
| `git_branches` | True | project |
| `git_commit` | False | project, message |
| `git_create_branch` | False | project, name |
| `git_diff` | True | project |
| `git_fetch` | False | project |
| `git_history` | True | project |
| `git_pull_ff` | False | project |
| `git_push` | False | project |
| `git_stage` | False | project, paths |
| `git_status` | True | project |
| `gui_displays` | True | — |
| `gui_focus` | False | bundle_id |
| `gui_mouse` | False | action, x, y |
| `gui_open_app` | False | name |
| `gui_press` | False | key |
| `gui_request_permissions` | False | — |
| `gui_screenshot` | True | — |
| `gui_scroll` | False | — |
| `gui_status` | True | — |
| `gui_tree` | True | — |
| `gui_type` | False | text |
| `gui_wait_title` | True | title |
| `gui_windows` | True | — |
| `launchd_restart` | False | label |
| `launchd_status` | True | — |
| `list_workspace` | True | — |
| `local_http_probe` | True | — |
| `machine_health` | True | — |
| `mcp_bridge_call` | False | target, tool |
| `mcp_bridge_list` | True | — |
| `mcp_bridge_read` | True | target, tool |
| `mcp_diagnostics` | True | — |
| `mcp_targets` | True | — |
| `network_listeners` | True | — |
| `package_capabilities` | True | — |
| `package_install` | False | formula |
| `package_installed` | True | formula |
| `package_job_status` | True | job_id |
| `process_snapshot` | True | — |
| `project_roots` | True | — |
| `project_task` | False | project, task |
| `read_file` | True | path |
| `read_service_log` | True | name |
| `restart_server` | False | — |
| `self_update_start` | False | — |
| `self_update_status` | True | — |
| `ssh_auth_diagnostics` | True | — |
| `ssh_diagnostic` | False | host |
| `ssh_download` | False | host, remote_path, local_path |
| `ssh_exec` | False | host, command |
| `ssh_identity_inspect` | True | — |
| `ssh_open` | False | host |
| `ssh_profile_approve_alias` | False | name |
| `ssh_profile_inventory` | True | — |
| `ssh_profile_register` | False | name, host, user |
| `ssh_pty_open` | False | host |
| `ssh_targets` | True | — |
| `ssh_transfer_begin` | False | direction, host, remote_path |
| `ssh_transfer_cancel` | False | transfer_id |
| `ssh_transfer_chunk` | False | transfer_id, offset, chunk_index |
| `ssh_transfer_finish` | False | transfer_id |
| `ssh_upload` | False | host, local_path, remote_path |
| `ssh_write_text` | False | host, remote_path, content |
| `system_info` | True | — |
| `terminal_capabilities` | True | — |
| `terminal_close` | False | session |
| `terminal_exec` | False | command |
| `terminal_list` | True | — |
| `terminal_open` | False | — |
| `terminal_read` | True | session |
| `terminal_resize` | False | session |
| `terminal_send` | False | session |
| `workspace_policy` | True | — |
| `write_file` | False | path, content |

## HTTPS attachment import / Импорт вложений

| Tool | Mode | Purpose |
|---|---|---|
| `fs_import_attachment` | W | Start binary streaming import from host-provided file descriptor to AgentWorkspace/downloads; requires filename, expected_bytes, expected_sha256; optional resume_id |
| `fs_import_url` | W | Stream a public HTTPS URL to downloads; requires filename, optional expected_bytes/expected_sha256/max_bytes/request_id; strict network checks, no domain allowlist |
| `fs_import_status` | R | Query own transfer_id and verified result; no payload or signed URL returned |

[Contract and usage](ATTACHMENT_IMPORT_SPEC.md); public HTTPS only; strict DNS/IP/TLS per redirect, no overwrite; actual updated-candidate Dot attachment/URL acceptance pending.
## One-time file link / Одноразовая ссылка на файл

| Tool | Mode | Purpose | Typical inputs / next step |
|---|---|---|---|
| `file_link` | W | Issue a one-time HTTPS download link for one local file: `file_link(path, ttl_s=None, with_sha=True)`. Returns url, expires_at, size_bytes, sha256 (issue-time snapshot; null when `with_sha=false`) and token_prefix8. | `path="/Users/you/Reports/q4.pdf", ttl_s=900` |

Semantics:

- **One-time HTTPS link.** The token is single-use: the first fetch consumes it and later fetches get 404. The token is consumed before the stream-limit check and fetch-time revalidation, so a failed fetch (429/403) also burns it — a retry requires a new link.
- **TTL.** Default 900 s. For files over 90 million bytes the TTL auto-scales to `size_bytes // 100_000` seconds; an explicit `ttl_s` is clamped to [60, 86400].
- **Path policy.** Any absolute path minus a six-group denylist (workspace secrets, `~/.ssh`/`~/.gnupg`, Keychains, browser profile stores, `/etc` password files, service data). The path is expanded and resolved (realpath, symlink-safe) before the denylist check.
- **Audit.** Events `issue`, `fetch_ok`, `fetch_fail`, `deny`, `unknown_token`, `expired`, `limit` are recorded; the full token is never logged — only `token_prefix8` for correlation.
- **Capability model.** The link is capability-based: the token in the URL is the authorization, and any client presenting it can fetch the file — the issuing connection is not enforced on fetch. The `binding_id` is used for audit correlation and the per-binding stream limit, not for fetch access control.
- **Stream limit.** At most 2 concurrent active streams per connection; a third concurrent fetch gets 429.
- Only the authenticated remote service issues links; stdio calls are refused.
