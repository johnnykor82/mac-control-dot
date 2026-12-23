# Owner-authorized remote access (Mac Control Dot candidate)

No remote connection is enabled by source checkout. The authenticated server binds 127.0.0.1:3211, distinct from the original service. The unauthenticated preview binds 127.0.0.1:3111 and must never be published. A real authenticated client and owner-approved HTTPS are mandatory. Read [acceptance](DOT-MACOS-ACCEPTANCE.md), [security](../SECURITY.md), and [OAuth setup](GITHUB_OAUTH_SETUP.md).

Use the bundled guided setup after a reviewed install. Create a separate owner GitHub OAuth App with the callback derived from the exact selected public URL (`/auth/callback` below the URL prefix). Do not reuse the original app/tokens. Configure and verify credentials through the trusted local wizard (owner-only storage), never paste secrets to the agent.

On a shared HTTPS host select `/maccontrol-dot` (or available Dot-specific numbered prefix). The setup tool compares both Tailscale status views and only adds the selected namespace's service and discovery routes; unrelated routes are preserved. Owner must explicitly confirm publication. On a dedicated host a validated root mount is supported. Never reset shared Funnel or publish to the old loopback port.

Commands from reviewed source on the authorized Mac: `python3 scripts/install_mac_control.py --setup`, `--network-diagnose`, `--github-oauth-guide`, `--setup-github-oauth`, `--github-oauth-check`, `--github-oauth-probe`, `--github-oauth-login-test`. For option details use `--help`. Local stdio remains local and does not provide OAuth.

Connection URL: selected HTTPS origin/prefix + `/mcp`. Test anonymous 401, successful owner OAuth, safe system_info and get_profile before enabling further tasks. Check local `mclog-dot`; the remote audit API exposes metadata only. If a platform restriction blocks a tool, stop, do not bypass; see [routing diagnostics](CHATGPT_LINK_ROUTING_DIAGNOSTICS.md).

Before stopping/removing, owner proves only this product's public forwarding is disabled. Rolling back and uninstalling must not touch the other installation or user projects.
