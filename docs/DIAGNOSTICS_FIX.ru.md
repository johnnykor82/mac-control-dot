# Диагностика Mac Control Dot

`"$HOME/MacControlDot/bin/maccontrol" doctor` проверяет готовность отдельной установки. Перед обращением к терминалу, пакетам, GUI или SSH используйте `terminal_capabilities`, `package_capabilities`, `gui_status`, `ssh_profile_inventory`. Для PTY нужен tmux. Нативный GUI требует разрешений владельца. Remote без авторизации должен возвращать 401. Используйте `mcp_diagnostics`, `audit_tail` и локальный `mclog-dot`. Успешный ответ MCP не равен exit_code=0. Не обходите запреты и не трогайте сторонние службы.
