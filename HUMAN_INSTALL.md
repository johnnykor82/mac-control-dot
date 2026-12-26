# Mac Control Dot — human installation guide

[Русская версия](HUMAN_INSTALL.ru.md) · [README](README.md) · [Installation through an agent](AGENT_INSTALL.md)

A complete, step-by-step guide for a human installing Mac Control Dot on a fresh macOS machine. If you prefer to install through your AI agent, use [AGENT_INSTALL.md](AGENT_INSTALL.md) instead.

## Before you start

- **This is a source candidate, not a published release.** The installation is versioned and non-destructive: it writes only under `~/MacControlDot` (plus CLI shims in `~/.local/bin` and a small PATH block in `~/.zprofile`). It never migrates, modifies or removes existing data, services or permissions of other software.
- **You will need:** internet access, your administrator password, roughly 15–40 minutes, and about 3 GB of free disk space.
- **System:** a fresh macOS on Apple Silicon. Run everything as your normal user — the installer refuses to run as root.

## Part 1 — prepare the system (one time)

### 1.1 Command Line Tools

```sh
xcode-select --install
```

Wait for the installer window to finish, then verify:

```sh
git --version
```

### 1.2 Homebrew

If Homebrew is already installed, skip to the verification. Otherwise install it:

```sh
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
```

**Critical PATH step (Apple Silicon).** Homebrew installs into `/opt/homebrew/bin/`, which is **not** on the default PATH. Run exactly these two lines:

```sh
echo 'eval "$(/opt/homebrew/bin/brew shellenv)"' >> ~/.zprofile
eval "$(/opt/homebrew/bin/brew shellenv)"
```

Then verify — **do not continue until this works**:

```sh
brew --version
```

### 1.3 uv and Python 3.13

The installer needs [uv](https://docs.astral.sh/uv/getting-started/installation/) to build an isolated Python environment, and Python 3.10 or newer:

```sh
brew install uv python@3.13
```

Verify both:

```sh
uv --version
python3 --version
```

## Part 2 — get the source

The repository is public; no login is required. Clone it:

```sh
git clone https://github.com/johnnykor82/mac-control-dot.git
cd mac-control-dot
```

Alternatively, use **Download ZIP** on the GitHub page and unzip the archive, then `cd` into the extracted folder.

## Part 3 — install

From the repository folder, first run the plan check. It validates the payload and reports what would happen — **it installs nothing**:

```sh
python3 scripts/install_mac_control.py --plan
```

Then install:

```sh
python3 scripts/install_mac_control.py --install
```

What to expect:

- **The native GUI is bundled with the repository** (a SHA256-pinned universal archive under `gui/`) and is installed automatically as part of `--install`. You do **not** need `--without-gui` or any extra archive.
- **Python 3.10+ guard:** if your `python3` is older than 3.10, the installer re-execs a 3.10+ interpreter it finds on the machine (PATH names, `/opt/homebrew/bin`, `/usr/local/bin`, uv-managed pythons). If none is found, it refuses with instructions instead of failing cryptically: install one with `brew install python@3.13` or `uv python install 3.13`, then re-run.
- The installer provisions `tmux` through Homebrew automatically (required for interactive terminals).
- On a fresh root it creates `~/MacControlDot` with immutable release snapshots under `releases/` and state under `data/`.
- In an interactive terminal it first asks for the setup language, prints the result JSON, and then starts the guided setup (Part 5) automatically.

**Expected success:** the final JSON report shows `"status": "installed"` with the key fields `entrypoint` (the stdio MCP launcher), `current`, `data`, `native_gui` (GUI helper status), `cli_commands` (registered `maccontrol`/`mclog` shims) and `"tmux": {"available": true, ...}`. A status of `setup_incomplete` means a prerequisite is still missing — the JSON says which one.

## Part 4 — verify the installation

The CLI shims (`maccontrol`, `mclog`) live in `~/.local/bin`. Open a **new Terminal session** so the PATH update takes effect, or export it in the current one:

```sh
export PATH="$HOME/.local/bin:$PATH"
```

Then check:

```sh
maccontrol status
"$HOME/MacControlDot/bin/maccontrol" doctor
```

`maccontrol status` reports the active release and workspace; `doctor` is a read-only readiness report covering installation, workspace, shell, PTY, SSH, MCP bridge, GUI, CLI and OAuth. The direct path `"$HOME/MacControlDot/bin/maccontrol"` works even without PATH.

## Part 5 — guided setup (interactive)

Run (or resume) the guided workflow in your own local terminal:

```sh
maccontrol setup
```

The guided setup walks you through, with plain-language prompts:

1. **TCC permissions for the GUI.** The installer cannot grant macOS privacy permissions for you. Open System Settings → Privacy & Security → **Accessibility** and **Screen Recording**, and enable **Mac Control Dot** yourself. The setup assistant launches the helper, opens the relevant settings pane and re-checks after you press Enter.
2. **OAuth (default: local DCR, no GitHub account).** Press Enter to choose local dynamic client registration (DCR). The installer **proactively unlocks your login keychain**: if it is locked, enter your password in the Terminal prompt or in the macOS SecurityAgent dialog that appears. The password is never logged or stored anywhere; only a random key stays inside the Keychain item managed by the native helper. Follow [docs/LOCAL_OAUTH_SETUP.md](docs/LOCAL_OAUTH_SETUP.md) for the full ChatGPT connection flow (pairing code, `APPROVE` confirmation).
3. **Remote access / Funnel (optional).** Publishing your MCP over the internet is never done automatically: after the anonymous 401 check passes, only an explicit `PUBLISH` confirmation in a separate wizard prompt enables the Tailscale Funnel route. Never expose the unauthenticated preview port (3111) to the internet. See [docs/REMOTE_ACCESS_GUIDE.md](docs/REMOTE_ACCESS_GUIDE.md).

Legacy GitHub OAuth remains supported but is not the default; see [docs/GITHUB_OAUTH_SETUP.md](docs/GITHUB_OAUTH_SETUP.md).

## Part 6 — removing the installation

Two removal levels, both non-interactive-safe and guarded by an installer-ownership marker:

### Normal uninstall (keeps your data)

```sh
python3 scripts/install_mac_control.py --uninstall
```

Removes the release snapshots, the `current`/`previous` pointers, the ownership marker, the `bin/maccontrol` launcher, the owned GUI app (moved to a recoverable backup under `data/backups`), unloads and removes the remote LaunchAgent `org.maccontrol.dot.remote`, and unregisters the CLI shims. **It preserves `~/MacControlDot/data`** (OAuth state, audit, configuration). The shared PATH block in `~/.zprofile` is removed only when `~/.local/bin` ends up empty; otherwise it stays, because other tools may still need it.

### Full purge (deletes everything the installer owns)

```sh
python3 scripts/install_mac_control.py --purge --yes
```

or interactively:

```sh
maccontrol uninstall --all
```

Full deletion is allowed **only at the default root `~/MacControlDot`** and only for an installer-owned directory. The interactive form asks you to **type `DELETE` to confirm** (pressing Enter also confirms). It deletes the entire root including `data` and removes the local OAuth Keychain entry after the native OS confirmation. Your user workspace (`~/AgentWorkspace` or your configured external workspace) is never touched.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `brew: command not found` after installing Homebrew | You skipped the PATH substep. Run the two `brew shellenv` lines from Part 1.2, then open a new terminal. |
| `uv: command not found` | `brew install uv`, then verify `uv --version`. |
| `Mac Control Dot installer requires Python 3.10+` | Install one: `brew install python@3.13` or `uv python install 3.13`, then re-run. The installer also auto-re-execs any 3.10+ interpreter it finds. |
| `Refusing symlink installation root` | Do not point `--root` at a symlinked path (e.g. under `/tmp` or `/var`). Use the default `~/MacControlDot`. |
| Keychain prompts / OAuth key refused | The login keychain is locked. Run `maccontrol setup` again and unlock it when prompted (Terminal password prompt or the SecurityAgent dialog). |
| `maccontrol` / `mclog` not found after install | Open a **new** terminal session, or run `export PATH="$HOME/.local/bin:$PATH"`. If still missing, check that the installer reported the shims in `cli_commands`. |
| Network errors during install or setup | Check your internet connection (and, in a VM, the VM's network). Installation and OAuth registration both require network access. |
| `setup_incomplete` in the install JSON | Read the JSON: it names the missing prerequisite (`tmux`, GUI helper). Re-run `maccontrol setup` for the guided path. |

## See also

- [README](README.md) — overview, safety and license.
- [AGENT_INSTALL.md](AGENT_INSTALL.md) — owner-guided installation through an agent, plus the required Dot user prompt.
- [docs/TOOLS.md](docs/TOOLS.md) — the full tool catalog.
- [docs/LOCAL_OAUTH_SETUP.md](docs/LOCAL_OAUTH_SETUP.md), [docs/REMOTE_ACCESS_GUIDE.md](docs/REMOTE_ACCESS_GUIDE.md), [docs/MCLOG.md](docs/MCLOG.md), [SECURITY.md](SECURITY.md).