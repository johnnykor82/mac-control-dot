# Каталог инструментов Mac Control

[English version](TOOLS.md) · [Установка](../README.ru.md) · [Правила рабочей папки агента](../AGENT_WORKSPACE_POLICY.md)


Каталог показывает возможности продукта, а не обещает доступность каждой операции сразу после установки. Набор объявленных и работающих инструментов зависит от настроек модулей, локальной конфигурации, установленных зависимостей, разрешений macOS и выбранного MCP-подключения. Полный набор из 101 включает 98 сохранённых и 3 инструмента импорта, в том числе семь опциональных фоновых нативных инструментов и get_profile только для авторизованного remote.

## Как читать каталог

**R** означает объявленный признак `readOnlyHint=true`; **W** — возможность изменения состояния и `readOnlyHint=false`. Это подсказки MCP, а не отдельная система авторизации. Инструмент R тоже может обращаться к сервису или читать личные сведения. Используйте оба вида только в пределах задачи, порученной владельцем.

В колонке параметров приведены характерные именованные аргументы, а не полная JSON-схема. Для пропущенных необязательных аргументов действуют значения по умолчанию; точную схему предоставляет подключённый сервер. Обозначения `returned_session_token`, `current_sha256`, `event_id`, `submission_token` означают значения из предыдущих ответов. Настоящие ключи доступа и полномочия задач нельзя копировать в документацию или журналы.

AgentWorkspace — обязательный основной каталог по умолчанию. Любое чтение, запись или выполнение вне его требует прямого согласия владельца именно для конкретной задачи. Внешний абсолютный проект указывается прямо, без глобального allowlist. audit_context не является разрешением.


**Управление workspace (CLI, не дополнительный MCP-инструмент):**
`maccontrol-dot workspace status`, `maccontrol-dot workspace set /путь`,
`maccontrol-dot workspace inventory --from OLD`,
`maccontrol-dot workspace migrate --from OLD --name old-server` (dry-run).
Копирование запускается только с `--execute --yes`. Обновление и удаление
не перемещают данные. [Руководство](WORKSPACE_MIGRATION.ru.md).

## Ориентация и рабочая папка — 2 инструмента

Эти вызовы помогают понять окружение до создания файлов и выбора модуля. Они не устанавливают зависимости и не изменяют разрешения macOS.

| Инструмент | Режим | Назначение | Пример параметров / следующий шаг |
| --- | --- | --- | --- |
| `system_info` | R | Сообщить общие сведения о версии ОС и Python без конфиденциальных данных. | Без аргументов. |
| `workspace_policy` | R | Показать рабочую папку агента, рекомендуемые подпапки и правила записи за её пределами. | Без аргументов; прочитайте перед созданием файлов. |

## Файлы разрешённых проектов — 11 инструментов

Используйте project="workspace" по умолчанию. Внешний абсолютный каталог доступен без регистрации только при конкретном разрешении владельца. Проверки OS-прав, обхода каталогов, символьных ссылок, SHA/CAS/backup сохраняются.

| Инструмент | Режим | Назначение | Пример параметров / следующий шаг |
| --- | --- | --- | --- |
| `project_roots` | R | По умолчанию AgentWorkspace; внешний абсолютный путь с согласия владельца без регистрации | Без аргументов; выберите один из возвращённых псевдонимов. |
| `fs_list` | R | Показать разрешённые файлы и каталоги выбранного проекта. | `project="workspace", path="projects", limit=100` |
| `fs_stat` | R | Проверить размер, время изменения, права и доступный хеш; при необходимости получить разрешённую ссылку на медиафайл. | `project="workspace", path="artifacts/report.txt"` |
| `fs_read` | R | Прочитать пронумерованные строки UTF-8 и получить SHA256 файла. | `project="workspace", path="artifacts/report.txt", start_line=1, max_lines=100` |
| `fs_search` | R | Найти буквальную подстроку при ограниченном обходе разрешённых текстовых файлов. | `project="workspace", pattern="TODO", path="projects"` |
| `fs_write` | W | Создать текст или атомарно заменить файл после проверки SHA256. Для Python проверяется синтаксис. | `project="workspace", path="artifacts/note.txt", content="Заметки проверки"`; для замены добавьте `expected_sha256=current_sha256`. |
| `fs_replace` | W | Заменить ровно одно вхождение текста с обязательным текущим SHA256. | `project="workspace", path="artifacts/note.txt", old="Заметки", new="Итоги", expected_sha256=current_sha256` |
| `fs_mkdir` | W | Создать каталог внутри разрешённого проекта. | `project="workspace", path="artifacts"` |
| `fs_move` | W | Переместить разрешённый файл или каталог в пределах проекта без перезаписи назначения. | `project="workspace", source="scratch/note.txt", destination="artifacts/note.txt"` |
| `fs_trash` | W | Переместить файл или каталог в закрытое хранилище восстановления с проверкой SHA256, без безвозвратного удаления. | `project="workspace", path="scratch/old.txt", expected_sha256=current_sha256` |
| `fs_restore` | W | Восстановить сохранённый файл или каталог без перезаписи существующего каталога. | `project="workspace", path="artifacts/note.txt", backup_id=returned_backup_id, expected_sha256=current_sha256` |

## Репозитории Git — 10 инструментов

Псевдоним проекта должен указывать непосредственно на корень репозитория. Например, владелец может разрешить псевдоним `repo` для репозитория внутри `workspace/projects`. Git-инструменты отключают хуки и ограничивают объём ответа; удалённые операции требуют действующей аутентификации Git и сети. Они не создают репозиторий и не дают самостоятельного разрешения на публикацию.

| Инструмент | Режим | Назначение | Пример параметров / следующий шаг |
| --- | --- | --- | --- |
| `git_status` | R | Показать текущую ветку и изменённые/неотслеживаемые файлы. | `project="repo"` |
| `git_diff` | R | Прочитать подготовленные или неподготовленные изменения, при необходимости одного файла. | `project="repo", path="README.md", staged=false` |
| `git_history` | R | Прочитать последние локальные коммиты без обращения к серверу. | `project="repo", count=12` |
| `git_branches` | R | Перечислить локальные ветки и ссылки на их коммиты. | `project="repo"` |
| `git_stage` | W | Добавить любые явные пути, без лимита 20 файлов, с лимитом байтов | `project="repo", paths=["README.md"]` |
| `git_commit` | W | Зафиксировать уже подготовленные изменения; эта операция отключает хуки и подпись коммита. | `project="repo", message="Document setup"` |
| `git_create_branch` | W | Создать локальную ветку без переключения на неё. | `project="repo", name="docs-update"` |
| `git_fetch` | W | Загрузить из выбранного remote, по умолчанию origin | `project="repo"` |
| `git_pull_ff` | W | Fast-forward из разрешённого remote без принудительного обновления | `project="repo"` |
| `git_push` | W | Публиковать в разрешённый remote без force по умолчанию | `project="repo"`; только по поручению владельца опубликовать изменения. |

## Диагностика Mac и разрешённые задания — 8 инструментов

Диагностика компьютера не требует входа в ChatGPT. Дополнительный `allowed_commands.json` не требуется. `project_task` может выполнять код тестов и сборки репозитория. Проверка состояния и явный перезапуск пользовательских LaunchAgent не требуют локального списка разрешённых меток; собственный Mac Control проверяйте через `mcp_diagnostics`, перезапускайте через `restart_server`.

| Инструмент | Режим | Назначение | Пример параметров / следующий шаг |
| --- | --- | --- | --- |
| `machine_health` | R | Показать место на диске, время работы и нагрузку на память. | Без аргументов. |
| `network_listeners` | R | Перечислить процессы и порты, принимающие TCP-соединения, без сетевых запросов. | `limit=50` |
| `local_http_probe` | R | Любой локальный TCP-порт 1-65535, GET/HEAD без редиректов | `port=8000, path="/health", method="GET"` |
| `project_task` | W | Любая команда без shell в разрешённом проекте или встроенный шаблон теста | `project="workspace", task="python_compile", path="projects/demo/main.py"` |

## Локальная оболочка и постоянные терминалы — 9 инструментов

Терминал доступен после авторизации без дополнительного `terminal_policy.json`. Неинтерактивные команды выполняются от пользователя службы; выбор проекта задаёт рабочий каталог, а не изоляцию. Интерактивным сессиям нужен `tmux`. Команды и нажатия клавиш могут существенно менять систему: используйте их только для порученной владельцем работы.

| Инструмент | Режим | Назначение | Пример параметров / следующий шаг |
| --- | --- | --- | --- |
| `terminal_capabilities` | R | Проверить доступность оболочки, терминальную политику и условия интерактивной работы. | Без аргументов. |
| `terminal_exec` | W | Запустить zsh-команду длиной до 8000 символов. Для длинной команды в рамках той же уже согласованной задачи используй доступный fs_write: сохрани новый скрипт в project=workspace, path=projects/<script>.py, затем запусти короткий terminal_exec. Повторного разрешения для той же задачи и области действий не требуется. Ошибка длины — проверка ввода, а не отказ в доступе; настоящие блокировки политики/безопасности не обходить. | `command="pwd", project="workspace", timeout_seconds=25` |
| `terminal_open` | W | Создать постоянный терминал tmux и вернуть идентификатор сессии. | `project="workspace", width=120, height=36` |
| `terminal_list` | R | Перечислить активные управляемые терминальные сессии. | Без аргументов. |
| `terminal_read` | R | Прочитать экран и недавнюю историю вывода управляемого терминала. | `session=returned_session_id, lines=100` |
| `terminal_send` | W | Передать буквальный текст или поддерживаемую клавишу в управляемый терминал. | `session=returned_session_id, text="pwd", key="Enter"` |
| `terminal_resize` | W | Изменить размер управляемого терминала в символах. | `session=returned_session_id, width=140, height=40` |
| `terminal_close` | W | Завершить одну явно указанную управляемую терминальную сессию. | `session=returned_session_id` |

## Поддержка пакетов — 4 инструмента

Homebrew поддерживает formula, cask и tap, для установки требуется согласие владельца на конкретную задачу. Другие менеджеры доступны через разрешённый terminal_exec, без произвольного shell в API пакетов.

| Инструмент | Режим | Назначение | Пример параметров / следующий шаг |
| --- | --- | --- | --- |
| `package_capabilities` | R | Проверить наличие Homebrew и tmux. | Без аргументов. |
| `package_installed` | R | Проверить Homebrew formula, cask или tap | `formula="tmux"` |
| `package_install` | W | Установить Homebrew formula/cask/tap с разрешения владельца для задачи | `formula="tmux"`; сохраните возвращённый ID задания. |
| `package_job_status` | R | Прочитать состояние задания, ограниченный хвост журнала и доступный код завершения. | `job_id=returned_job_id` |

## SSH-серверы и удалённая работа — 17 инструментов

SSH может подключаться к любому разрешённому владельцем адресу и использовать любой доступный private identity key без регистрации профиля. Первый неизвестный серверный ключ принимается OpenSSH accept-new, изменившийся известный ключ отклоняется. Клиентский ключ и серверный host key выполняют разные функции.

| Инструмент | Режим | Назначение | Пример параметров / следующий шаг |
| --- | --- | --- | --- |
| `ssh_targets` | R | Перечислить локально настроенные серверы и имена фиксированных диагностических команд. | Без аргументов. |
| `ssh_profile_inventory` | R | Показать псевдонимы SSH config и сведения о необязательных сохранённых профилях. | Без аргументов. |
| `ssh_identity_inspect` | R | По умолчанию прочитать локальные метаданные SSH-файлов, пользователя и агента без запуска подпроцесса; при необходимости проверить эффективные настройки разрешённого сервера без подключения. | Без аргументов для локальных сведений; необязательный `host="demo"` должен указывать на существующий OpenSSH-хост. |
| `ssh_auth_diagnostics` | R | Проверить доступность SSH-ключей и агента. | Без аргументов. |
| `ssh_profile_approve_alias` | W | Разрешить существующий псевдоним SSH config для последующей работы. | `name="demo"` после настройки этого псевдонима владельцем. |
| `ssh_profile_register` | W | Зарегистрировать профиль сервера; это не создаёт ключ и не подтверждает доверие серверу. | `name="demo", host="server.example", user="operator", port=22` |
| `ssh_diagnostic` | W | Любая разрешённая SSH-команда, может изменять систему | `host="demo", command="uptime"` |
| `ssh_exec` | W | Любой разрешённый хост и читаемый пользователем identity_file | `host="demo", command="pwd", timeout_seconds=30` |
| `ssh_open` | W | Прямое подключение к согласованному SSH-хосту без регистрации | `host="demo"`; далее используйте терминальные инструменты. |
| `ssh_pty_open` | W | Интерактивный SSH с необязательным identity_file | `host="demo"`; сохраните возвращённый ID терминальной сессии. |

| `ssh_upload` | W | Загрузить файл из разрешённой папки Mac через SFTP; сверить SHA-256 и опубликовать без частичного файла. | `host="demo", local_path="projects/app.py", remote_path="/home/user/app.py"` |
| `ssh_download` | W | Скачать файл с сервера в разрешённую рабочую папку Mac, проверить SHA-256. | `host="demo", remote_path="/home/user/result.csv", local_path="downloads/result.csv"` |
| `ssh_write_text` | W | Записать созданный агентом UTF-8 текст (до 512 КиБ) через MCP без heredoc и `ssh_exec`. | `host="demo", remote_path="/home/user/script.py", content="print(42)\n"` |
| `ssh_transfer_begin` | W | Начать или возобновить потоковую загрузку или скачивание, получить `transfer_id` и текущий offset. | `direction="upload", host="demo", remote_path="/home/user/large.bin", total_size=104857600` |
| `ssh_transfer_chunk` | W | Передать блок до 64 КиБ (MCP base64 + SHA-256) или прочитать блок скачиваемого файла. | `transfer_id=returned_transfer_id, offset=0, chunk_index=0, data_base64="...", chunk_sha256="..."` |
| `ssh_transfer_finish` | W | Проверить полный SHA-256 и атомарно опубликовать результат. | `transfer_id=returned_transfer_id, expected_sha256=full_sha256` |
| `ssh_transfer_cancel` | W | Отменить передачу и очистить собственные временные файлы. | `transfer_id=returned_transfer_id` |


SFTP использует стандартный OpenSSH, как и `ssh_exec`: Host-алиасы, `Include`, `ProxyJump`, ключи и агент. Отдельная регистрация не требуется. На SSH-сервере нужен Python 3. Данные передаются по SFTP; base64 применяется только для двоичных данных внутри JSON MCP. Для удалённых исходников используйте `ssh_write_text`, а не большие heredoc в `ssh_exec`. При перезаписи `expected_remote_sha256` повторно проверяется непосредственно перед атомарным переименованием без блокировок; небольшая гонка со сторонними процессами остаётся. Локальная папка для загрузки — разрешённый проект; пути назначения на удалённом сервере определяются разрешениями SSH-пользователя. Подробности: [SSH/SFTP](SSH_SFTP_TRANSFER_SPEC.md).

## Приложения macOS и общий рабочий стол — 13 инструментов


| Инструмент | Режим | Назначение | Пример параметров / следующий шаг |
| --- | --- | --- | --- |
| `gui_status` | R | Проверить разрешения, активное приложение и сведения об экранах. | Без аргументов. |
| `gui_displays` | R | Перечислить ID дисплеев, глобальные координаты и размеры в пикселях. | Без аргументов; используйте фактическую геометрию экрана. |
| `gui_windows` | R | Перечислить видимые окна, приложения и координаты. | Без аргументов. |
| `gui_tree` | R | Прочитать ограниченное дерево Accessibility активного приложения или указанного процесса. | `pid=0, max_depth=4, max_nodes=120` |
| `gui_screenshot` | R | Сделать уменьшенный снимок дисплея в формате JPEG. | `display_id=0, max_width=1200` |
| `gui_wait_title` | R | Недолго ждать появления элемента Accessibility с заданным названием. | `title="Save", timeout_seconds=8` |
| `gui_request_permissions` | W | Попросить macOS показать поддерживаемые запросы разрешений конфиденциальности. | Без аргументов; разрешения выдаёт владелец в настройках macOS. |
| `gui_open_app` | W | Запустить установленное приложение по имени. | `name="TextEdit"` |
| `gui_focus` | W | Активировать уже работающее приложение по точному bundle ID. | `bundle_id="com.apple.TextEdit"` |
| `gui_mouse` | W | Переместить указатель, выполнить нажатие/двойное нажатие/правое нажатие или перетаскивание. | `action="left_click", x=observed_x, y=observed_y` после изучения экрана. |
| `gui_press` | W | Нажать поддерживаемую клавишу с необязательными модификаторами. | `key="s", modifiers=["cmd"]` |
| `gui_type` | W | Вставка Unicode до 32768 символов / 128 КиБ с восстановлением clipboard | `text="Черновые заметки"` после определения нужного поля. |
| `gui_scroll` | W | Прокрутить содержимое под текущим положением указателя. | `dx=0, dy=3` |

## Подключённые MCP-сервисы — 4 инструмента

Mac Control автоматически находит MCP из настроек Claude Desktop, Claude CLI, Cursor и VS Code. Для нового сервера можно сразу передать HTTP(S)-URL или `target_spec` для stdio; `mcp_targets.json` необязателен. У каждого сервера свои аутентификация и схемы инструментов. Сначала получите каталог: вызвать инструмент через обёртку чтения можно только при явной отметке read-only в метаданных сервера. Необязательные медиааргументы используют настроенный ограниченный механизм передачи файлов, а не произвольный доступ к диску.

| Инструмент | Режим | Назначение | Пример параметров / следующий шаг |
| --- | --- | --- | --- |
| `mcp_targets` | R | Показать обнаруженные MCP-подключения и типы транспорта без секретов. | Без аргументов. |
| `mcp_bridge_list` | R | Получить схемы инструментов из URL, обнаруженного имени или stdio. | `target="https://server.example/mcp"` или `target_spec={"type":"stdio",...}`. |
| `mcp_bridge_read` | R | Вызвать инструмент сервера, явно объявленный read-only. | `target="demo", tool=discovered_read_tool, arguments={}` |
| `mcp_bridge_call` | W | Вызвать разрешённый инструмент сервера через обёртку, допускающую изменения. | `target="demo", tool=discovered_tool, arguments=validated_arguments` |

## Обслуживание, журналы и вызовы совместимости

Эти инструменты доступны на полном локальном/авторизованном удалённом сервере, но не в ограниченном HTTP-просмотре только для чтения. Чтение/запись текста обслуживания ограничены 256 КиБ. Файловый совместимый интерфейс пишет только в workspace; разрешённые исходники поставки доступны только для чтения. Изменяемых исполняемых расширений с горячей загрузкой здесь нет. Ответы аудита содержат метаданные вызовов вместо запросов, аргументов и ответов; журналы службы возвращаются как очищенные диагностические фрагменты.

Разрешено чтение исходников `scripts/dev_mcp_server.py`, `scripts/setup_remote_service.py`, `src/mac_control/maintenance_ops.py`, `src/mac_control/audit_middleware.py`. Чтение журнала ограничено 8 МиБ на файл; поиск аудита просматривает не более 50 000 строк и использует семидневное хранение аудита. Совместимый диспетчер принимает не более 128 КиБ JSON-аргументов и не добавляет исполняемые обработчики из workspace.

| Инструмент | Режим | Назначение | Пример параметров / следующий шаг |
| --- | --- | --- | --- |
| `audit_tail` | R | Прочитать последние корректные события аудита с метаданными инструментов. | `limit=20` |
| `audit_search` | R | Найти события по инструменту, статусу и буквальному тексту при ограниченном сканировании. | `tool="fs_write", status="exception", limit=30` |
| `list_workspace` | R | Список workspace или явно разрешённого абсолютного каталога | `path="workspace/artifacts", limit=100` |
| `process_snapshot` | R | Все имена процессов и CPU/память без аргументов команд | `limit=40` |
| `read_service_log` | R | Очищенный журнал по имени или разрешённому абсолютному пути | `name="stderr", lines=25`; доступны stdout, stderr, restart. |
| `mcp_diagnostics` | R | Состояние собственного MCP и дополнительно разрешённые log_paths | Без аргументов. |
| `read_file` | R | Доступный файл по разрешению владельца; AgentWorkspace по умолчанию | `path="workspace/artifacts/note.txt"` |
| `write_file` | W | Разрешённая запись с CAS/SHA и бэкапом; workspace по умолчанию | `path="workspace/artifacts/note.txt", content="Уточнённая заметка", expected_sha256=current_sha256` |
| `self_update_start` | W | Обновление отдельной версии Dot с откатом. | Без аргументов |
| `self_update_status` | R | Прочитать состояние независимого обновления; `worker_missing` означает потерю watchdog. | Без аргументов |
| `restart_server` | W | Запланировать отложенный перезапуск проверенного загруженного удалённого LaunchAgent этой установки. | Без аргументов; `restart_scheduled` не доказывает успешный перезапуск. |
| `custom_query` | R | Вызвать разрешённую операцию чтения из неизменяемой поставки или получить каталог операций. | `operation="help"`; затем `operation="fs_list", arguments={"project":"workspace","path":"."}` |
| `custom_command` | W | Вызвать операцию неизменяемой поставки с JSON-аргументами и теми же настройками доступности модулей. | `operation="fs_mkdir", arguments={"project":"workspace","path":"artifacts"}` |

## Как выбрать подходящий сценарий

Для документов и кода используйте файловые и Git-инструменты, затем запрошенные тесты или сборку проекта. Терминал нужен, когда структурированные инструменты не покрывают задачу и доступ к оболочке разрешён. Для другой машины сначала проверьте OpenSSH-алиасы и диагностику, затем выполняйте удалённые команды.


Если результат изменяющего действия неопределён, сначала проверьте сохранённое состояние запроса, задания или события, а не повторяйте действие сразу. При конфликте SHA256 заново прочитайте файл и согласуйте изменения. Отсутствующие модуль, псевдоним цели, разрешение или вход требуют выполнения соответствующего условия; само наличие имени инструмента этого не отменяет.

## Exact supported inventory / Точный список поддерживаемых инструментов

All 98 names; the server supplies authoritative JSON schemas and optional features depend on mode/permissions. Each operation requires `audit_context`, apart from the OpenAI profile tool `get_profile`, which accepts an empty argument object per the OpenAI profile contract.

| Tool | Read only | Required arguments (apart from audit_context) |
|---|---|---|
| `audit_search` | True | — |
| `audit_tail` | True | — |
| `background_app_action` | False | session_token, window_ref, element_path, expected_role, expected_title, action |
| `background_app_capture` | True | session_token, window_ref |
| `background_app_close` | False | session_token |
| `background_app_create` | False | bundle_id |
| `background_app_elements` | True | session_token, window_ref |
| `background_app_list` | True | — |
| `background_app_windows` | True | session_token |
| `chat_marker_issue` | True | — |
| `custom_command` | False | operation |
| `custom_query` | True | — |
| `file_link` | False | path |
| `fs_list` | True | — |
| `fs_mkdir` | False | project, path |
| `fs_move` | False | project, source, destination |
| `fs_read` | True | project, path |
| `fs_replace` | False | project, path, old, new, expected_sha256 |
| `fs_restore` | False | project, path, backup_id |
| `fs_search` | True | project, pattern |
| `fs_stat` | True | project, path |
| `fs_trash` | False | project, path, expected_sha256 |
| `fs_write` | False | project, path, content |
| `get_profile` | True | — (no `audit_context`; empty object per OpenAI profile contract) |
| `git_branches` | True | project |
| `git_commit` | False | project, message |
| `git_create_branch` | False | project, name |
| `git_diff` | True | project |
| `git_fetch` | False | project |
| `git_history` | True | project |
| `git_pull_ff` | False | project |
| `git_push` | False | project |
| `git_stage` | False | project, paths |
| `git_status` | True | project |
| `gui_displays` | True | — |
| `gui_focus` | False | bundle_id |
| `gui_mouse` | False | action, x, y |
| `gui_open_app` | False | name |
| `gui_press` | False | key |
| `gui_request_permissions` | False | — |
| `gui_screenshot` | True | — |
| `gui_scroll` | False | — |
| `gui_status` | True | — |
| `gui_tree` | True | — |
| `gui_type` | False | text |
| `gui_wait_title` | True | title |
| `gui_windows` | True | — |
| `launchd_restart` | False | label |
| `launchd_status` | True | — |
| `list_workspace` | True | — |
| `local_http_probe` | True | — |
| `machine_health` | True | — |
| `mcp_bridge_call` | False | target, tool |
| `mcp_bridge_list` | True | — |
| `mcp_bridge_read` | True | target, tool |
| `mcp_diagnostics` | True | — |
| `mcp_targets` | True | — |
| `network_listeners` | True | — |
| `package_capabilities` | True | — |
| `package_install` | False | formula |
| `package_installed` | True | formula |
| `package_job_status` | True | job_id |
| `process_snapshot` | True | — |
| `project_roots` | True | — |
| `project_task` | False | project, task |
| `read_file` | True | path |
| `read_service_log` | True | name |
| `restart_server` | False | — |
| `self_update_start` | False | — |
| `self_update_status` | True | — |
| `ssh_auth_diagnostics` | True | — |
| `ssh_diagnostic` | False | host |
| `ssh_download` | False | host, remote_path, local_path |
| `ssh_exec` | False | host, command |
| `ssh_identity_inspect` | True | — |
| `ssh_open` | False | host |
| `ssh_profile_approve_alias` | False | name |
| `ssh_profile_inventory` | True | — |
| `ssh_profile_register` | False | name, host, user |
| `ssh_pty_open` | False | host |
| `ssh_targets` | True | — |
| `ssh_transfer_begin` | False | direction, host, remote_path |
| `ssh_transfer_cancel` | False | transfer_id |
| `ssh_transfer_chunk` | False | transfer_id, offset, chunk_index |
| `ssh_transfer_finish` | False | transfer_id |
| `ssh_upload` | False | host, local_path, remote_path |
| `ssh_write_text` | False | host, remote_path, content |
| `system_info` | True | — |
| `terminal_capabilities` | True | — |
| `terminal_close` | False | session |
| `terminal_exec` | False | command |
| `terminal_list` | True | — |
| `terminal_open` | False | — |
| `terminal_read` | True | session |
| `terminal_resize` | False | session |
| `terminal_send` | False | session |
| `workspace_policy` | True | — |
| `write_file` | False | path, content |

## HTTPS attachment import / Импорт вложений

| Tool | Mode | Purpose |
|---|---|---|
| `fs_import_attachment` | W | Start binary streaming import from host-provided file descriptor to AgentWorkspace/downloads; requires filename, expected_bytes, expected_sha256; optional resume_id |
| `fs_import_url` | W | Stream a public HTTPS URL to downloads; requires filename, optional expected_bytes/expected_sha256/max_bytes/request_id; strict network checks, no domain allowlist |
| `fs_import_status` | R | Query own transfer_id and verified result; no payload or signed URL returned |

[Contract and usage](ATTACHMENT_IMPORT_SPEC.md); public HTTPS only; strict DNS/IP/TLS per redirect, no overwrite; actual updated-candidate Dot attachment/URL acceptance pending.

## One-time file link / Одноразовая ссылка на файл

| Tool | Mode | Purpose | Typical inputs / next step |
|---|---|---|---|
| `file_link` | W | Выдать одноразовую HTTPS-ссылку на скачивание одного локального файла: `file_link(path, ttl_s=None, with_sha=True)`. Возвращает url, expires_at, size_bytes, sha256 (снимок на момент выдачи; null при `with_sha=false`) и token_prefix8. | `path="/Users/you/Reports/q4.pdf", ttl_s=900` |

Семантика:

- **Одноразовая HTTPS-ссылка.** Токен одноразовый: первое скачивание его использует, повторные запросы получают 404. Токен расходуется до проверки лимита стримов и повторной валидации пути при скачивании, поэтому неудачный запрос (429/403) тоже его сжигает — повтор требует новой ссылки.
- **TTL.** По умолчанию 900 с. Для файлов больше 90 млн байт TTL автоматически масштабируется как `size_bytes // 100_000` секунд; явный `ttl_s` ограничивается диапазоном [60, 86400].
- **Политика путей.** Любой абсолютный путь минус denylist из шести групп (секреты workspace, `~/.ssh`/`~/.gnupg`, Keychains, хранилища профилей браузеров, файлы паролей `/etc`, данные сервиса). Путь раскрывается (expanduser) и разрешается (realpath, безопасно к симлинкам) перед проверкой denylist.
- **Аудит.** Записываются события `issue`, `fetch_ok`, `fetch_fail`, `deny`, `unknown_token`, `expired`, `limit`; полный токен не логируется — только `token_prefix8` для корреляции.
- **Модель возможностей.** Ссылка — capability-токен: авторизацию даёт сам токен в URL, и любой клиент, предъявивший ссылку, может скачать файл — выдавшее подключение на скачивании не проверяется. `binding_id` используется для аудита и лимита стримов на привязку, а не для контроля доступа при скачивании.
- **Лимит стримов.** Не более 2 одновременных активных стримов на подключение; третий параллельный запрос получает 429.
- Ссылки выдаёт только аутентифицированный удалённый сервис; вызовы по stdio отклоняются.
