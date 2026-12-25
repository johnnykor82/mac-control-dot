[Русский](README.ru.md)

# Mac Control Dot

Independent, owner-controlled macOS MCP server based on Mac Control. This is a source candidate, not an installed or published release. All 97 retained + 2 attachment import tools are described in [catalog](docs/TOOLS.md); supported modules include files, Git, terminal, native GUI, SSH/SFTP, local diagnostics, downstream MCP, maintenance and audit. Dot handles agent coordination internally.

## Installation and safety

Prerequisites: macOS on Apple Silicon; Python 3.10+ for the installer (an older `python3` makes it re-exec a found 3.10+ interpreter, or refuse with install instructions); [uv](https://docs.astral.sh/uv/getting-started/installation/) (`brew install uv`); network access. The installer provisions `tmux` through Homebrew; `brew install tmux` ahead of time is optional.

Read [agent installation](AGENT_INSTALL.md), [workspace convention](AGENT_WORKSPACE_POLICY.md), and [acceptance plan](docs/DOT-PLAN.md). The installation has a separate default root `~/MacControlDot`; its owner marker, helper (`org.maccontrol.dot.gui`), remote LaunchAgent (`org.maccontrol.dot.remote`), authenticated port 3211, optional preview port 3111 and shared HTTPS mount `/maccontrol-dot` differ from those of the original. Preferred CLI commands are `maccontrol` (management) and `mclog` (activity); `maccontrol-dot` and `mclog-dot` remain compatible. The installer preserves conflicting commands and reports the exact alternative; the default installation also supports `"$HOME/MacControlDot/bin/maccontrol"` and `"$HOME/MacControlDot/bin/mclog"` independent of PATH. Existing data, software, permissions and remote routes are not migrated automatically. The agent workspace remains `~/AgentWorkspace` unless an independently approved path is supplied.

`python3 scripts/install_mac_control.py --plan` checks the payload without installation. A reviewed universal native-helper RC archive with SHA256 must be provided for the candidate (or the GUI may be explicitly skipped, which does not establish full readiness). See the [macOS acceptance protocol](docs/DOT-MACOS-ACCEPTANCE.md). The old product's update feed and GUI binaries cannot be used with this variant.

Use the [local OAuth setup guide](docs/LOCAL_OAUTH_SETUP.md) (default; no GitHub identity), [legacy GitHub OAuth guide](docs/GITHUB_OAUTH_SETUP.md), [remote access guide](docs/REMOTE_ACCESS_GUIDE.md), [log monitor](docs/MCLOG.md) and [security policy](SECURITY.md). All normal authorizations, owner scopes, SSH identity checks, file SHA/CAS checks, audit context and native TCC remain required. The owner-approved user prompt is reproduced verbatim in [AGENT_INSTALL.md](AGENT_INSTALL.md#пользовательский-промпт-dot-копируемый-текст). Do not copy tokens or change existing personal settings automatically.

License: MIT (see LICENSE). Original source and history retained in Git. [Русский](README.ru.md).

GitHub Actions are manual-only pending the owner-approved macOS acceptance run.

### HTTPS attachment import

`fs_import_attachment` and `fs_import_status`: [contract, safety bounds and activation](docs/ATTACHMENT_IMPORT_SPEC.md). Host support is required; native Dot live transfer is not yet verified. No additional listeners or external services.
