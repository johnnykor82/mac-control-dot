[English](README.md)

# Mac Control Dot

Отдельная версия Mac Control для работы через Dot. Кандидат в релиз из исходников, не установленный и не опубликованный продукт. Сохранены 97 исходных инструментов и добавлены 2 для импорта в полном режиме: файлы, Git, терминал, нативный GUI, SSH/SFTP, диагностика, downstream MCP, обслуживание и аудит. Управление субагентами осуществляется штатно внутри Dot. [Полный каталог инструментов](docs/TOOLS.ru.md).

Предварительные требования: macOS на Apple Silicon; Python 3.10+ для инсталлятора (устаревший `python3` вызывает re-exec на найденный интерпретатор 3.10+ либо понятный отказ с инструкцией по установке); [uv](https://docs.astral.sh/uv/getting-started/installation/) (`brew install uv`); доступ в сеть. Инсталлятор сам ставит `tmux` через Homebrew; предварительный `brew install tmux` не обязателен.

Перед установкой: [инструкция агенту](AGENT_INSTALL.md), [правила рабочей папки](AGENT_WORKSPACE_POLICY.md), [план](docs/DOT-PLAN.md), [приёмка на macOS](docs/DOT-MACOS-ACCEPTANCE.md). Независимые каталог `~/MacControlDot`, LaunchAgent `org.maccontrol.dot.remote`, помощник `org.maccontrol.dot.gui`, порт remote 3211, preview 3111, HTTPS-префикс `/maccontrol-dot`, команды `maccontrol` (управление) и `mclog` (активность). Совместимые `maccontrol-dot` и `mclog-dot` остаются; при конфликте чужая команда не заменяется, мастер показывает альтернативу. Пользовательский workspace прежний: `~/AgentWorkspace`, если владелец не задаёт иной. Старая установка и её данные не мигрируются автоматически.

Проверка состава без установки: `python3 scripts/install_mac_control.py --plan`. Для полной установки тестового кандидата понадобится новый проверенный универсальный нативный пакет с SHA256; сборка выполняется на Mac. Старые бинарники и канал обновления не используются.

[Локальный OAuth](docs/LOCAL_OAUTH_SETUP.md) (по умолчанию, без аккаунта GitHub) · [Прежний GitHub OAuth](docs/GITHUB_OAUTH_SETUP.md) · [Удалённый доступ](docs/REMOTE_ACCESS_GUIDE.md) · [mclog](docs/MCLOG.md) · [Безопасность](SECURITY.md). [Пользовательский промпт Dot](AGENT_INSTALL.md#пользовательский-промпт-dot-копируемый-текст) приведён дословно в инструкции по установке по разрешению владельца. Текущие настройки владельца автоматически не изменяются. Доступ к инструменту не отменяет проверок прав, SHA/CAS, SSH и TCC.

Лицензия MIT. [English](README.md).

Проверки GitHub Actions запускаются только вручную после отдельного решения владельца о macOS-прогоне. Сборка ещё не принята на macOS.

### HTTPS attachment import

`fs_import_attachment` and `fs_import_status`: [contract, safety bounds and activation](docs/ATTACHMENT_IMPORT_SPEC.md). Host support is required; native Dot live transfer is not yet verified. No additional listeners or external services.
