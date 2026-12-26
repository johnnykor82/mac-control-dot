[Русский](README.ru.md)

# Mac Control Dot

Mac Control Dot is a macOS MCP server that lets your AI assistant work on your
Mac: files, Git, terminal/tmux, native macOS GUI (mouse, keyboard, screenshots,
Accessibility tree), SSH/SFTP to other machines, local diagnostics, connecting
other MCP servers, maintenance and audit.

## What this gives you

Mac Control Dot turns your own Mac into a machine your AI assistant can work
on — under your explicit control, with audit and confirmations intact.

- **It allows almost completely replacing OpenAI Codex — though without access
  to Astra 6.3; the most recent model available as of today is Astra 6.2 Ultra.**
- **Computer access and control on a Mac base:** files, Git, terminal/tmux,
  native macOS GUI control, SSH/SFTP to other machines, local diagnostics,
  package support, maintenance and audit — all described in the [tool
  catalog](docs/TOOLS.md).
- **Connecting other MCP servers:** Mac Control discovers existing MCP
  connections and can bridge to further downstream MCP servers over HTTP(S) or
  stdio, each with its own authentication.
- **Example — video editing through MCP DaVinci Resolve:** this pairing has
  been tested in practice; an agent successfully performed video editing
  through the DaVinci Resolve MCP connected this way.

## Required Dot user instruction

**The intended functionality works only if you paste the user instruction (Dot
user prompt) into your Dot's settings.** Without it, Dot does not receive the
complete rule set for dispatching subagents, routing messages and controlling
the machine. The copyable prompt is reproduced in full in [AGENT_INSTALL.md —
"Dot user prompt (copyable text)"](AGENT_INSTALL.md#dot-user-prompt-copyable-text);
copy that block in full into Dot's user instructions.

## Installation — two paths

1. **Install through your agent** — [AGENT_INSTALL.md](AGENT_INSTALL.md): the
   owner-guided flow for agent-executed installation and the required Dot user
   prompt.
2. **Install yourself, step by step** — [HUMAN_INSTALL.md](HUMAN_INSTALL.md):
   the complete guide for a human on a fresh macOS (Apple Silicon).

## Watching agent activity (mclog)

Every action the agent takes on your Mac can be watched through the **mclog**
logger: each tool call with time, command, arguments and result, errors and
running operations, plus history with an hourly activity histogram. The audit
is kept locally (JSONL log), with no external telemetry; tool response bodies
are not recorded. Start it with the `mclog` command in a separate terminal.
Details — [docs/MCLOG.md](docs/MCLOG.md).

## Installation and safety

Prerequisites: macOS on Apple Silicon; Python 3.10+ for the installer (an
older `python3` makes it re-exec a found 3.10+ interpreter, or refuse with
install instructions); [uv](https://docs.astral.sh/uv/getting-started/installation/)
(`brew install uv`); network access. The installer provisions `tmux` through
Homebrew itself.

Installation goes into a separate `~/MacControlDot` directory; your workspace
stays `~/AgentWorkspace`. Management commands — `maccontrol`, activity
watching — `mclog`. Payload check without installation:
`python3 scripts/install_mac_control.py --plan`. The native GUI helper is
bundled with the repository (SHA256-pinned archive under `gui/`) and is
installed automatically by `--install`.

Remote access is configured separately: [local OAuth](docs/LOCAL_OAUTH_SETUP.md),
[remote access](docs/REMOTE_ACCESS_GUIDE.md). Security policy —
[SECURITY.md](SECURITY.md).

License: MIT. [Русский](README.ru.md).