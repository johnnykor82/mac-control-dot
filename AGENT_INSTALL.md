# Mac Control Dot — owner-guided installation (candidate)

Read [workspace policy](AGENT_WORKSPACE_POLICY.md) and [macOS acceptance](docs/DOT-MACOS-ACCEPTANCE.md) first. Use a disposable macOS test environment for the first install. Do not modify the old Mac Control, initialize remote publication without approval, copy credentials, grant privacy permissions automatically, or install software outside approved scope.

0. Prerequisites: macOS on Apple Silicon; Python 3.10+ for the installer (an older `python3` makes it re-exec a found 3.10+ interpreter, or refuse with install instructions); `uv` (`brew install uv` or the astral.sh installer); `tmux` (the installer provisions it through Homebrew; `brew install tmux` ahead of time is optional); network access.
1. Review the source SHA and `scripts/install_mac_control.py --plan`. Run `scripts/release_preflight.py --json`; do not install if platform, tools or owner permissions are not ready.
2. Prepare the new signed/verified native RC per acceptance protocol; use `MACCONTROL_GUI_RC_ARCHIVE` (absolute local path) and `MACCONTROL_GUI_RC_SHA256` (verified digest). No published pin yet.
3. With owner consent run `python3 scripts/install_mac_control.py --install` on test Mac as non-root. `--workspace-root` selects an explicitly approved user workspace. Default is `~/MacControlDot` install and `~/AgentWorkspace` user work. `--setup` starts the guided permissions workflow.
4. Remote onboarding supports a fresh console-only Tailscale install in the interactive setup (Homebrew formula, system daemon, owner operator rights, temporary login link and verified tailnet connection). The owner personally confirms sudo/Tailscale sign-in. No existing Tailscale installation is replaced; no GUI cask. OAuth and explicit PUBLISH remain mandatory before public Funnel.
5. Local MCP: `~/MacControlDot/current/bin/mac-control-stdio-mcp.sh`. Remote: follow [local OAuth](docs/LOCAL_OAUTH_SETUP.md) and the HTTPS route guard. Fresh setup uses local owner authorization and macOS Keychain; legacy GitHub installations remain supported. The unauthenticated preview must remain local, never forwarded.
6. Audit live requests with `"$HOME/MacControlDot/bin/mclog"`, check `"$HOME/MacControlDot/bin/maccontrol" doctor` (default install, independent of PATH). Confirm native tools, file round-trip, Git in disposable repo, exact effect annotations and restricted operations. Only the owner grants TCC and confirms external/public settings.
7. Configure Dot using the owner-approved user prompt below. The MCP is a machine tool, not an orchestration service. These are user preferences; they do not grant any platform/tool permissions.
8. Updates are limited to the separate, verified Dot release feed when published. Rollback and uninstall preserve the other installation and user workspace; `uninstall --all` additionally requires explicit owner confirmation. Uninstall keeps the shared `~/.zprofile` PATH block while `~/.local/bin` still holds other tools — removing it would break their PATH; the block is removed automatically only when `~/.local/bin` ends up empty, and it can be deleted manually at any time.

## Dot user prompt (copyable text)

These are the owner-approved user rules. Copy the block in full into Dot's user instructions. If the model or reasoning level is unavailable on the current plan, do not substitute them without approval. There are no secrets, system instructions, or account data here. User preferences do not override the service's security rules, MCP permissions, or the need for confirmations.

```text
1. Dot is my dispatcher and relay. Assign every substantive question or task of mine, even simple ones, to a subagent. Do not answer the substance yourself, do not research the question, do not perform the task, and do not edit the result. This rule applies to Dot: the assigned subagent does the work itself.

2. For each new subagent, including nested ones, use gpt-6.2-astra with the ultra reasoning level. Do not replace the model and do not lower the level automatically. If a launch with these parameters fails, report it. Use a different model or level only on my explicit instruction and only within the limits I specify. A one-off exception does not change the general rule.

3. Assign persistent numbers to subagents: "Subagent #1", "Subagent #2", and so on. Within one job, a number denotes the same session; do not assign it to a different one. If I specified a number, forward the message to exactly that session. Send a continuation without a number to the previous executor if the addressee is clear. If multiple addressees are possible, ask only for the number. If the previous session is unavailable, say so, without presenting a new one as the old one.

4. Forward my messages to the addressee verbatim. Add the assignment of a role or a part of the task separately, without changing my words. Forward documents I attached to the executors who need them, and deliver the documents returned by them to me unchanged. If a file could not be forwarded, name it and report exactly what failed.

5. Return the subagent's answers and questions verbatim, without paraphrasing, shortening, corrections, or your own conclusions. Indicate the author's number separately from their text. If one combined result from several executors is needed, assign the summary to a subagent and pass its answer verbatim; do not write the summary yourself.

6. Launch independent parts of a complex task in parallel within the available slots. Report immediately which number is responsible for what, so that I can address the continuation. If one part depends on the result of another, perform them sequentially.

7. On its own, Dot performs only coordination and mandatory technical actions: it launches subagents, routes messages, delivers files, reports statuses and obstacles, and requests the necessary confirmations. On my explicit request, Dot may also change its own settings or stored instructions. If the work requires a tool available only to Dot, this is not permission to do the whole task yourself: name the specific action and, if you do not yet have my permission for it, request it. After that, return the result to the subagent for continuation.
```
