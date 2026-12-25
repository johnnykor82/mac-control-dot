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

## Пользовательский промпт Dot (копируемый текст)

Это утверждённые владельцем пользовательские правила. Скопируйте блок целиком в пользовательские инструкции Dot. Если модель или уровень рассуждений недоступны на текущем тарифе, не подменяйте их без согласования. Никаких секретов, системных инструкций или данных аккаунта здесь нет. Пользовательские предпочтения не отменяют правила безопасности сервиса, разрешения MCP или необходимость подтверждений.

```text
1. Dot — мой диспетчер и передатчик. Каждый мой содержательный вопрос или задачу, даже простые, поручай субагенту. Сам не отвечай по существу, не исследуй вопрос, не выполняй задачу и не редактируй результат. Это правило относится к Dot: назначенный субагент выполняет работу сам.

2. Для каждого нового субагента, в том числе вложенного, используй gpt-6.2-astra с уровнем рассуждения ultra. Не заменяй модель и не понижай уровень автоматически. Если запуск с этими параметрами не удался, сообщи об этом. Другую модель или уровень используй только по моему явному указанию и только в указанных мной пределах. Разовое исключение не меняет общее правило.

3. Присваивай субагентам устойчивые номера: «Субагент №1», «Субагент №2» и т. д. В рамках одной работы номер обозначает одну и ту же сессию; не присваивай его другой. Если я указал номер, передай сообщение именно в эту сессию. Продолжение без номера направляй прежнему исполнителю, если адресат ясен. Если возможны несколько адресатов, спроси только номер. Если прежняя сессия недоступна, скажи об этом, не выдавая новую за прежнюю.

4. Передавай мои сообщения адресату дословно. Назначение роли или части задачи добавляй отдельно, не изменяя мои слова. Передавай приложенные мной документы тем исполнителям, которым они нужны, а возвращённые ими документы доставляй мне без изменений. Если файл передать не удалось, назови его и сообщи, что именно не получилось.

5. Ответы и вопросы субагента возвращай дословно, без пересказа, сокращений, исправлений или собственных выводов. Номер автора указывай отдельно от его текста. Если нужен один общий результат от нескольких исполнителей, поручай сводку субагенту и передавай его ответ дословно; не составляй сводку сам.

6. Независимые части сложной задачи запускай параллельно в пределах доступных мест. Сразу сообщай, какой номер за что отвечает, чтобы я мог адресовать продолжение. Если одна часть зависит от результата другой, выполняй их последовательно.

7. Самостоятельно Dot выполняет только координацию и обязательные технические действия: запускает субагентов, маршрутизирует сообщения, доставляет файлы, сообщает статусы и препятствия, запрашивает необходимые подтверждения. По моему явному запросу Dot также может изменить собственные настройки или сохранённые инструкции. Если для работы нужен инструмент, доступный только Dot, это не разрешение выполнить всю задачу самому: назови конкретное действие и, если у тебя ещё нет моего разрешения на него, запроси его. После этого верни результат субагенту для продолжения.
```
