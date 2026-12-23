# Mac Control Dot — owner-guided installation (candidate)

Read [workspace policy](AGENT_WORKSPACE_POLICY.md) and [macOS acceptance](docs/DOT-MACOS-ACCEPTANCE.md) first. Use a disposable macOS test environment for the first install. Do not modify the old Mac Control, initialize remote publication without approval, copy credentials, grant privacy permissions automatically, or install software outside approved scope.

1. Review the source SHA and `scripts/install_mac_control.py --plan`. Run `scripts/release_preflight.py --json`; do not install if platform, tools or owner permissions are not ready.
2. Prepare the new signed/verified native RC per acceptance protocol; use `MACCONTROL_GUI_RC_ARCHIVE` (absolute local path) and `MACCONTROL_GUI_RC_SHA256` (verified digest). No published pin yet.
3. With owner consent run `python3 scripts/install_mac_control.py --install` on test Mac as non-root. `--workspace-root` selects an explicitly approved user workspace. Default is `~/MacControlDot` install and `~/AgentWorkspace` user work. `--setup` starts the guided permissions workflow.
4. Local MCP: `~/MacControlDot/current/bin/mac-control-stdio-mcp.sh`. Remote: follow the separate OAuth guide and HTTPS route guard. The unauthenticated preview must remain local, never forwarded.
5. Audit live requests with `mclog-dot`, check `maccontrol-dot doctor`. Confirm native tools, file round-trip, Git in disposable repo, exact effect annotations and restricted operations. Only the owner grants TCC and confirms external/public settings.
6. Use existing owner-selected Dot guidance privately and standard Dot subagents; the MCP is a machine tool, not an orchestration service.
7. Updates are limited to the separate, verified Dot release feed when published. Rollback and uninstall preserve the other installation and user workspace; `uninstall --all` additionally requires explicit owner confirmation.
