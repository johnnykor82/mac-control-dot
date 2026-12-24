# Mac Control Dot diagnostics

`"$HOME/MacControlDot/bin/maccontrol" doctor` distinguishes incomplete setup and verifies the owned install. Terminal/PTY needs zsh/tmux. Inspect `terminal_capabilities`, `package_capabilities`, `gui_status` and `ssh_profile_inventory` before diagnosing operations. Native GUI requires separate owner-approved TCC. Remote 401 without auth is expected. Use `mcp_diagnostics`, `audit_tail`, and local `mclog-dot` with explicit task scope. Status=ok alone is not shell exit success. Never bypass a denied operation or replace an unrelated service.
