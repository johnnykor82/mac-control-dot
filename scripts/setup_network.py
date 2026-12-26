#!/usr/bin/env python3
"""Owner-guided remote connectivity and Tailscale Funnel setup.

All diagnoses and instructions are read-only. Enabling Funnel is a separate
explicit, interactive command; no public endpoint is enabled by installation.
"""
from __future__ import annotations
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from urllib.parse import urlsplit

try:
    from .setup_language import detect_language, text
    from . import setup_tailscale
    from .release_preflight import inspect
    from .setup_oauth import check as check_oauth, public_origin, owner_identity
    from .shared_funnel_routes import choose, analyze, backend_for, compare_preserved
except ImportError:  # Allow direct execution: python scripts/setup_network.py
    from setup_language import detect_language, text
    import setup_tailscale
    from release_preflight import inspect
    from setup_oauth import check as check_oauth, public_origin, owner_identity
    from shared_funnel_routes import choose, analyze, backend_for, compare_preserved

DEFAULT_ROOT = Path.home() / "MacControlDot"
PORT = 3211


def run(argv: list[str], timeout: int = 12) -> subprocess.CompletedProcess:
    return subprocess.run(argv, text=True, capture_output=True, timeout=timeout,
                          check=False, env={**os.environ, "TAILSCALE_BE_CLI": "1"})


def _embedded_tailscale_clis():
    for app in (Path("/Applications/Tailscale.app"),
                Path.home() / "Applications/Tailscale.app"):
        embedded = app / "Contents/MacOS/Tailscale"
        if embedded.is_file() and os.access(embedded, os.X_OK):
            yield str(embedded)


def tailscale_cli() -> str | None:
    """Locate an existing CLI, including the console-only Homebrew variant.

    Both App Store and Standalone variants can expose HTTP ports through
    Funnel. No separate tailscaled daemon or symlink is required.
    """
    executable = shutil.which("tailscale")
    if executable:
        return executable
    return next(_embedded_tailscale_clis(), None) or setup_tailscale.console_cli()


def _release_version(value) -> str | None:
    match = re.match(r"^(\d+\.\d+\.\d+)(?:-|$)", value) if isinstance(value, str) else None
    return match.group(1) if match else None


def _ip_values(value: object) -> list[str]:
    """Tailscale may return JSON null while NeedsLogin. Accept only real IP
    strings from a list; never iterate a malformed string/dict/nested list."""
    if not isinstance(value, (list, tuple)):
        return []
    valid = []
    for item in value:
        if not isinstance(item, str):
            continue
        try:
            valid.append(str(ipaddress.ip_address(item)))
        except ValueError:
            continue
    return valid


def tailscale_state() -> dict:
    executable = tailscale_cli()
    if not executable:
        return {"installed": False, "logged_in": False}
    version = run([executable, "version"])
    status = run([executable, "status", "--json"])
    # The console client can return a nonzero exit while logged out, with
    # a valid NeedsLogin status. Preserve safe state/CLI, never AuthURL or peers.
    try:
        data = json.loads(status.stdout)
    except ValueError:
        data = {}
    if not isinstance(data, dict):
        data = {}
    device = data.get("Self") if isinstance(data.get("Self"), dict) else {}
    client_version = (version.stdout.splitlines() or ["unknown"])[0]
    daemon_release = _release_version(data.get("Version"))
    client_release = _release_version(client_version)
    mismatch = bool(daemon_release and client_release and daemon_release != client_release)
    node_id = device.get("ID")
    if mismatch and isinstance(node_id, str) and node_id and data.get("BackendState") == "Running":
        for candidate in _embedded_tailscale_clis():
            if candidate == executable:
                continue
            try:
                candidate_version = run([candidate, "version"])
                candidate_status = run([candidate, "status", "--json"])
                candidate_data = json.loads(candidate_status.stdout)
            except (OSError, subprocess.TimeoutExpired, ValueError):
                continue
            candidate_client = (candidate_version.stdout.splitlines() or ["unknown"])[0]
            candidate_device = candidate_data.get("Self") if isinstance(candidate_data, dict) else None
            if (candidate_version.returncode == 0 and candidate_status.returncode == 0
                    and isinstance(candidate_device, dict) and candidate_device.get("ID") == node_id
                    and candidate_data.get("BackendState") == "Running"
                    and _release_version(candidate_data.get("Version")) == daemon_release
                    and _release_version(candidate_client) == daemon_release):
                executable, client_version, data, device = candidate, candidate_client, candidate_data, candidate_device
                mismatch = False
                break
    return {
        "installed": True, "logged_in": status.returncode == 0 and data.get("BackendState") == "Running",
        "device_dns_name": device["DNSName"].rstrip(".") if isinstance(device.get("DNSName"), str) else "",
        "backend_state": data["BackendState"] if isinstance(data.get("BackendState"), str) else "unknown",
        "version": client_version,
        "daemon_version": daemon_release,
        "version_mismatch": mismatch,
        "cli_path": executable,
        "tailscale_ips": _ip_values(device.get("TailscaleIPs")),
    }


def publication_state(executable: str, hostname: str, *, language: str = "ru",
                      prefix: str | None = None) -> dict:
    """Read both views; accept only an empty or exactly matching publication.

    ServeConfig fields: https://github.com/tailscale/tailscale/blob/main/ipn/serve.go
    Unknown, foreground, service and additional routes require owner review.
    """
    configs = []
    for command in ("funnel", "serve"):
        try:
            result = run([executable, command, "status", "--json"])
            if result.returncode != 0:
                return {"status": "unreadable", "reason": command + text(language, ' status failed', ' status завершилась с ошибкой')}
            config = json.loads(result.stdout)
        except (OSError, subprocess.TimeoutExpired, ValueError):
            return {"status": "unreadable", "reason": command + text(language, ' status is unavailable or returned invalid JSON', ' status недоступен или вернул некорректный JSON')}
        if config is None:
            config = {}
        if not isinstance(config, dict):
            return {"status": "unreadable", "reason": command + text(language, ' status returned an unknown format', ' status вернул неизвестный формат')}
        # Only documented empty optional maps can be omitted during comparison.
        for key in ("TCP", "Web", "AllowFunnel", "Services", "Foreground"):
            if key in config and config[key] in ({}, None):
                del config[key]
        configs.append(config)
    if json.dumps(configs[0], sort_keys=True) != json.dumps(configs[1], sort_keys=True):
        return {"status": "conflict", "reason": text(language, 'Funnel and Serve configurations do not match', 'Конфигурации Funnel и Serve не совпадают')}
    if not configs[0]:
        return {"status": "empty"}
    target = hostname + ":443"
    expected = {
        "TCP": {"443": {"HTTPS": True}},
        "Web": {target: {"Handlers": {"/": {"Proxy": f"http://127.0.0.1:{PORT}"}}}},
        "AllowFunnel": {target: True},
    }
    # JSON comparison distinguishes required booleans from numeric 0/1.
    if not prefix and json.dumps(configs[0], sort_keys=True) == json.dumps(expected, sort_keys=True):
        return {"status": "existing_matching", "public_url": "https://" + hostname}
    if not prefix and isinstance(configs[0].get("Web"), dict):
        # Preserve an already-root-mounted Mac Control even if unrelated
        # services were later added to its same HTTPS listener.
        target = hostname + ":443"
        web = configs[0]["Web"]
        handlers = web.get(target, {}).get("Handlers")
        if (set(configs[0]) == {"TCP", "Web", "AllowFunnel"}
                and json.dumps(configs[0]["TCP"], sort_keys=True)
                    == json.dumps(expected["TCP"], sort_keys=True)
                and json.dumps(configs[0]["AllowFunnel"], sort_keys=True)
                    == json.dumps(expected["AllowFunnel"], sort_keys=True)
                and set(web) == {target} and isinstance(handlers, dict)
                and handlers.get("/") == {"Proxy": f"http://127.0.0.1:{PORT}"}):
            return {"status": "existing_matching",
                    "public_url": "https://" + hostname}
    # Shared host: allow ONLY additive namespace-specific handlers. Unrelated
    # handlers are fingerprinted and must remain identical during publication.
    shared = (analyze(configs[0], hostname, prefix)
              if prefix else choose(configs[0], hostname))
    if shared["status"] == "conflict":
        return {**shared, "reason": text(language,
                 "Existing routes do not exactly match a safe Mac Control namespace: ",
                 "Существующие маршруты не соответствуют безопасному пространству Mac Control: ")
                 + shared.get("reason", "unknown")}
    return shared


def assert_public_route_safe_for_uninstall(root: Path, *, known_remote_service: bool = False,
                                          input_fn=input) -> dict:
    """Keep the owned service alive until its public forwarding is disabled.

    The caller establishes service ownership before setting known_remote_service.
    This guard never changes Tailscale, reverse proxies, routers or launchd.
    """
    config_path = root.expanduser() / "data/remote_auth.json"
    configured = None
    if config_path.exists() or config_path.is_symlink():
        try:
            configured = check_oauth(root)
        except (OSError, ValueError, RuntimeError):
            raise RuntimeError("Не удалось проверить сохранённую OAuth-конфигурацию; перед остановкой сервиса проверьте публичные маршруты вручную") from None
    elif not known_remote_service:
        return {"status": "not_applicable"}
    origin = configured["public_url"].rstrip("/") if configured else ""
    hostname = urlsplit(origin).hostname or ""
    if configured and not hostname.endswith(".ts.net"):
        if not known_remote_service:
            return {"status": "not_applicable"}
        print("Перед остановкой Mac Control отключите его публичный маршрут на HTTPS-прокси.")
        print("Уберите проброс TCP 443 только если им не пользуются другие сайты и сервисы.")
        print(f"Удалите только маршрут {origin} к 127.0.0.1:{PORT}, сохранив чужие сайты и маршруты.")
        print("Иначе после удаления другой процесс на локальном порту 3211 может стать доступен из интернета.")
        if not sys.stdin.isatty():
            raise RuntimeError("Нужно интерактивное подтверждение владельца: публичный proxy/port-forward отключён")
        if input_fn("После отключения этого публичного маршрута введите DISABLED для продолжения удаления: ").strip().casefold() not in ("", "disabled"):
            raise RuntimeError("Отключение публичного proxy/port-forward не подтверждено; сервис сохранён")
        return {"status": "owner_confirmed_proxy_disabled"}
    instructions = (
        "Проверьте `tailscale funnel status --json` и `tailscale serve status --json`; "
        f"найдите маршрут {origin or 'Mac Control'} к http://127.0.0.1:{PORT} и вручную отключите только его. "
        "Если оба статуса подтверждают, что это единственный маршрут HTTPS 443, используйте "
        "`tailscale funnel --https=443 off`; при других маршрутах сначала разберите их вручную. "
        "Не выполняйте reset и не удаляйте чужие маршруты. Затем повторите удаление Mac Control."
    )
    executable = tailscale_cli()
    if not executable:
        raise RuntimeError("Tailscale CLI недоступен; отсутствие публичного маршрута не подтверждено. " + instructions)
    prefix = urlsplit(origin).path.rstrip("/")
    state = (publication_state(executable, hostname, prefix=prefix)
             if prefix else publication_state(executable, hostname))
    if prefix and state["status"] == "shared_available":
        # The published OAuth/MCP namespace is absent, but other services
        # still share 443. The installer must never require removing them.
        return {"status": "no_owned_public_routes", "other_routes_preserved": True}
    if state["status"] != "empty":
        raise RuntimeError("Остановка/удаление запрещены до отключения публичного маршрута 3211. " + instructions)
    return {"status": "no_active_routes"}


def _guided_tailscale(local: dict) -> dict:
    try:
        state = tailscale_state()
    except (OSError, subprocess.TimeoutExpired, ValueError):
        state = {"installed": False, "logged_in": False,
                 "error": "Tailscale CLI status is unavailable"}
    addresses = local.get("local_addresses")
    if not isinstance(addresses, dict):
        addresses = {}
    local_ips = {value for family in ("ipv4", "ipv6")
                 for value in _ip_values(addresses.get(family))}
    # Defense in depth for partial/legacy/malformed state and mocks.
    state["tailscale_ips"] = _ip_values(state.get("tailscale_ips"))
    state["interface_verified"] = bool(local_ips.intersection(state["tailscale_ips"]))
    return state


def guided_network(root: Path, *, network: bool = True, input_fn=input, language: str = "ru") -> dict:
    """Select a remote HTTPS route; optionally bootstrap the console client.

    Only explicit interactive INSTALL/CONNECT act on Tailscale. The default,
    READY recheck and direct HTTPS route are read-only. Publication remains a
    separate authenticated, guarded owner action.
    """
    base = inspect(network=network)
    ipv4 = []
    for value in base.get("local_addresses", {}).get("ipv4", []):
        try:
            ipv4.append(ipaddress.IPv4Address(value))
        except ValueError:
            continue
    private = any(ip in ipaddress.ip_network(cidr) for ip in ipv4
                  for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
    shared = any(ip in ipaddress.ip_network("100.64.0.0/10") for ip in ipv4)
    echo = base.get("external_ipv4", {})
    report = {
        "schema": 1, "status": "manual_setup_required",
        "incoming_reachable": "not_tested", "external_connectivity_verified": False,
        "publication_performed": False,
        "ip_signal": {"private_ipv4_present": private, "shared_ipv4_present": shared,
                      "external_ipv4_checked": "address" in echo,
                      "external_ipv6_checked": "address" in base.get("external_ipv6", {})},
    }
    print(text(language, 'Network checks complete; network settings were not changed.', 'Проверка сети завершена; настройки сети не изменялись.'))
    print(text(language, 'External IP lookup response: ', 'Ответ внешнего сервиса определения IP: ') + (text(language, 'received', 'получен') if "address" in echo else text(language, 'unavailable or check skipped', 'недоступен или проверка пропущена')))
    print(text(language, 'Private local IPv4: ', 'Локальный частный IPv4: ') + (text(language, 'detected', 'обнаружен') if private else text(language, 'not detected', 'не обнаружен')))
    print(text(language, 'Shared IPv4 address in 100.64.0.0/10: ', 'Адрес IPv4 из общего диапазона 100.64.0.0/10: ') + (text(language, 'detected', 'обнаружен') if shared else text(language, 'not detected', 'не обнаружен')))
    print(text(language, 'Private and shared addresses can indicate NAT or VPN; they cannot confirm ISP CGNAT.', 'Частные и общие адреса могут указывать на NAT или VPN; они не позволяют подтвердить CGNAT у провайдера.'))
    print(text(language, 'An external public IP response does not prove incoming HTTPS is reachable, even when it matches the local IP.', 'Ответ внешнего сервиса с публичным IP не доказывает доступность входящего HTTPS, даже при совпадении с локальным IP.'))
    print(text(language, 'Ask your ISP about a public IP and check incoming HTTPS from another network.', 'Уточните у провайдера наличие белого IP и проверьте входящий HTTPS из другой сети.'))
    while True:
        answer = input_fn(text(language, 'Do you have a public IP with reachable incoming HTTPS? [yes/no/unknown/quit]: ', 'У вас есть белый (публичный) IP с доступным входящим HTTPS? [yes/no/unknown/quit]: ')).strip().casefold()
        answer = {"да": "yes", "д": "yes", "нет": "no", "н": "no",
                  "не знаю": "unknown", "выход": "quit", "в": "quit"}.get(answer, answer)
        if answer in ("yes", "y", "no", "n", "unknown", "don't know", "quit", "q"):
            break
        print(text(language, 'Enter yes, no, unknown or quit (Russian equivalents are also accepted).', 'Введите yes, no, unknown или quit (русские варианты также принимаются).'))
    if answer in ("quit", "q"):
        return {**report, "status": "cancelled"}
    if answer in ("yes", "y"):
        print(text(language, 'Use a public HTTPS domain with a trusted TLS certificate.', 'Используйте публичный HTTPS-домен с доверенным TLS-сертификатом.'))
        print(text(language, 'After configuring OAuth and verifying anonymous HTTP 401 responses, configure an HTTPS reverse proxy', 'После настройки OAuth и проверки анонимного ответа HTTP 401 настройте обратный HTTPS-прокси'))
        print(text(language, 'on TCP 443 and forward TCP 443 to that proxy on your router, if used.', 'на TCP 443 и проброс TCP 443 к этому прокси на маршрутизаторе, если он используется.'))
        print(text(language, f"Mac Control must listen only on 127.0.0.1:{PORT}; proxy HTTPS to this local service.",
                   f"Mac Control должен слушать только 127.0.0.1:{PORT}; проксируйте HTTPS на этот локальный сервис."))
        print(text(language, 'Proxy all paths on this HTTPS domain, including /mcp, /.well-known/ and /auth/callback.', 'Проксируйте все пути этого HTTPS-домена, включая /mcp, /.well-known/ и /auth/callback.'))
        print(text(language, 'TCP 80 is needed only for HTTP-01 certificate validation or HTTP to HTTPS redirects.', 'TCP 80 нужен только при необходимости HTTP-01 для сертификата или перенаправления HTTP на HTTPS.'))
        print(text(language, f"Do not forward TCP {PORT} on the router or expose it on a LAN or public interface.",
                   f"Не пробрасывайте TCP {PORT} на маршрутизаторе и не открывайте его на LAN или публичном интерфейсе."))
        while True:
            value = input_fn(text(language, 'Public HTTPS domain URL (https://control.example.com) or quit: ', 'Публичный HTTPS-адрес домена (https://control.example.com) или quit: ')).strip()
            if value.casefold() in ("quit", "q", "выход", "в"):
                return {**report, "status": "cancelled"}
            try:
                origin = public_origin(value)
                parsed = urlsplit(origin)
                host = parsed.hostname or ""
                try:
                    ipaddress.ip_address(host)
                except ValueError:
                    is_domain = "." in host and all(
                        label and len(label) <= 63 and label[0].isalnum() and label[-1].isalnum()
                        and all(c.isascii() and (c.isalnum() or c == "-") for c in label)
                        for label in host.split("."))
                else:
                    is_domain = False
                if not is_domain or parsed.port not in (None, 443):
                    raise ValueError(text(language, 'Provide an HTTPS domain on TCP 443', 'Укажите HTTPS-домен на TCP 443'))
                break
            except ValueError:
                print(text(language, 'Provide a public HTTPS domain on TCP 443, without a path or credentials.', 'Укажите публичный HTTPS-домен на TCP 443, без пути и учётных данных.'))
        return {**report, "status": "ready_for_oauth", "route": "direct_https",
                "public_url": origin, "requires_owner_https_setup": True}

    report["route"] = "tailscale_funnel"
    state = _guided_tailscale(base)
    def ready() -> bool:
        return bool(state.get("installed") and state.get("logged_in") and
                    state.get("cli_path") and state.get("interface_verified") and
                    state.get("device_dns_name", "").endswith(".ts.net"))
    if not ready():
        print(text(language, 'A connected Tailscale client and its matching local network interface are required.', 'Нужны подключённый клиент Tailscale и соответствующий локальный сетевой интерфейс.'))
        print(text(language, 'For a new installation this wizard uses the console-only Homebrew tailscale formula, not the GUI app:', 'Для новой установки мастер использует консольную формулу Homebrew tailscale, без GUI:'))
        print("https://tailscale.com/docs/install/mac")
        print(text(language, 'Create a Tailscale account if needed, sign in personally, and approve any network permissions. Existing clients, routes and Exit Node selection are not reset.', 'Создайте учётную запись Tailscale, если её нет, войдите самостоятельно и подтвердите сетевые разрешения. Существующие клиенты, маршруты и выбор Exit Node не сбрасываются.'))
    while not ready():
        if not state.get("installed"):
            prompt = text(language,
                'Enter INSTALL to install the console formula, start its root daemon and grant this macOS user Tailscale operator rights; enter READY to recheck a manual setup; Enter to defer: ',
                'Введите INSTALL для установки консольной формулы, запуска системного daemon и выдачи текущему пользователю прав оператора Tailscale; READY для проверки ручной настройки; Enter — отложить: ')
        elif not state.get("logged_in") and state.get("cli_path") and state.get("backend_state") in ("NeedsLogin", "NoState", "Stopped"):
            prompt = text(language,
                'Enter CONNECT to request a Tailscale sign-in link and wait for owner login; READY to recheck; Enter to defer: ',
                'Введите CONNECT, чтобы получить ссылку входа Tailscale и дождаться входа владельца; READY для проверки; Enter — отложить: ')
            if (state.get("cli_path") in setup_tailscale.CLI_PATHS
                    and state.get("backend_state") in ("NeedsLogin", "NoState")):
                prompt = text(language,
                    'Enter CONNECT for owner sign-in; OPERATOR to explicitly grant this user operator rights on the running logged-out console daemon (no restart); READY to recheck; Enter to defer: ',
                    'CONNECT — вход владельца; OPERATOR — явно выдать текущему пользователю права оператора запущенного консольного daemon без входа (без перезапуска); READY — проверить; Enter — отложить: ')
        elif (state.get("installed") and not state.get("logged_in")
              and state.get("backend_state") == "unknown"):
            prompt = text(language,
                'Enter START to resume a fresh Homebrew console daemon/operator setup if no prior daemon/state exists; enter READY to recheck; Enter to defer: ',
                'Введите START, чтобы продолжить настройку свежего консольного daemon и прав оператора, только если нет прежнего daemon/состояния; READY для проверки; Enter — отложить: ')
        else:
            prompt = text(language,
                'Check Tailscale daemon/interface or complete the owner login, then enter READY to recheck; Enter to defer: ',
                'Проверьте daemon/интерфейс Tailscale или завершите вход владельца, затем введите READY; Enter — отложить: ')
        answer = input_fn(prompt).strip().casefold()
        if answer == "install" and not state.get("installed"):
            bootstrap = setup_tailscale.install_console(language=language)
            report["tailscale_bootstrap"] = bootstrap
            print(text(language, 'Tailscale console bootstrap status: ', 'Статус установки консольного Tailscale: ') + bootstrap["status"])
            if bootstrap["status"] == "homebrew_required":
                print(text(language, 'Install Homebrew through its official installer, then resume setup.', 'Установите Homebrew штатным инсталлятором, затем повторите настройку.'))
                print("https://brew.sh/")
            elif bootstrap["status"] != "console_ready_for_login":
                print(text(language, 'Recheck the actual installation/daemon before retrying; no automatic replacement or forced restart.', 'Проверьте фактическую установку/daemon перед повтором; автоматической замены и принудительного перезапуска нет.'))
        elif (answer == "start" and state.get("installed") and not state.get("logged_in")
              and state.get("backend_state") == "unknown"):
            bootstrap = setup_tailscale.resume_console_start(language=language)
            report["tailscale_bootstrap"] = bootstrap
            print(text(language, 'Tailscale console bootstrap status: ', 'Статус установки консольного Tailscale: ') + bootstrap["status"])
        elif (answer == "operator" and state.get("installed") and not state.get("logged_in")
                and state.get("cli_path") in setup_tailscale.CLI_PATHS
                and state.get("backend_state") in ("NeedsLogin", "NoState")):
            bootstrap = setup_tailscale.resume_console_operator(language=language)
            report["tailscale_bootstrap"] = bootstrap
            print(text(language, 'Tailscale console bootstrap status: ', 'Статус установки консольного Tailscale: ') + bootstrap["status"])
        elif (answer == "connect" and state.get("installed") and not state.get("logged_in")
                and state.get("cli_path") and state.get("backend_state") in ("NeedsLogin", "NoState", "Stopped")):
            joined = setup_tailscale.interactive_join(state["cli_path"], language=language)
            report["tailscale_login"] = joined
            print(text(language, 'Tailscale sign-in status: ', 'Статус входа Tailscale: ') + joined["status"])
        elif answer not in ("ready", "готово"):
            return {**report, "tailscale": state}
        state = _guided_tailscale(inspect(network=False))
        if not ready():
            print(text(language, 'The Tailscale client or interface is not verified yet; check the owner steps and recheck or defer setup.', 'Клиент или интерфейс Tailscale пока не подтверждён; проверьте шаги владельца и повторите проверку или отложите настройку.'))
    if state.get("version_mismatch"):
        print(text(language,
            "WARNING: Tailscale CLI and daemon versions differ. Review the installed Tailscale variants and update the CLI for the running daemon; no software was changed.",
            "ВНИМАНИЕ: версии CLI и демона Tailscale различаются. Проверьте установленные варианты Tailscale и обновите CLI для работающего демона; программы не изменялись."))
    preferred_prefix = None
    try:
        existing_oauth = check_oauth(root)
    except (OSError, ValueError, RuntimeError):
        existing_oauth = None
    if isinstance(existing_oauth, dict):
        saved = urlsplit(str(existing_oauth.get("public_url", "")))
        if saved.hostname == state["device_dns_name"]:
            preferred_prefix = saved.path.rstrip("/") or None
    existing = publication_state(state["cli_path"], state["device_dns_name"],
                                 language=language, prefix=preferred_prefix)
    report.update({"tailscale": state, "publication_state": existing})
    if existing["status"] not in ("empty", "existing_matching",
                                  "shared_available", "shared_partial",
                                  "shared_matching"):
        print(text(language, 'The existing Funnel/Serve configuration cannot be safely used: ', 'Нельзя безопасно использовать существующую конфигурацию Funnel/Serve: ') + existing["reason"])
        print(text(language, 'Review it manually; the wizard made no changes.', 'Проверьте её вручную; мастер не вносил изменений.'))
        return report
    if existing["status"] == "existing_matching":
        print(text(language, 'The existing Funnel route exactly matches Mac Control; it will be reused without replacement.', 'Существующий маршрут Funnel точно соответствует Mac Control; он будет использован без замены.'))
    print(text(language, 'The Tailscale client is running and its assigned IP was found on a local interface.', 'Клиент Tailscale работает, его назначенный IP найден на локальном интерфейсе.'))
    print(text(language, 'This does not prove internet reachability: public HTTPS is checked later from an external network.', 'Это не доказывает доступность из интернета: публичный HTTPS проверяется позже из внешней сети.'))
    print(text(language, 'Next, configure local owner OAuth (or existing GitHub OAuth) for this URL:', 'Далее настройте локальный OAuth владельца (или существующий GitHub OAuth) для адреса:'))
    origin = existing.get("public_url") or "https://" + state["device_dns_name"]
    print(origin)
    print(text(language, 'Your Tailscale network may require MagicDNS, HTTPS and owner authorization for Funnel.', 'В вашей сети Tailscale могут потребоваться MagicDNS, HTTPS и разрешение владельца на Funnel.'))
    print(text(language, 'Publication requires configured OAuth, an anonymous HTTP 401 response and separate owner confirmation with PUBLISH.', 'Для публикации нужны настроенный OAuth, анонимный ответ HTTP 401 и отдельное подтверждение владельца PUBLISH.'))
    print("https://tailscale.com/docs/reference/tailscale-cli/funnel")
    return {**report, "status": "ready_for_oauth", "public_url": origin}


def diagnose(*, network: bool = False) -> dict:
    base = inspect(network=network)
    ts = tailscale_state()
    # Local interface addresses alone cannot prove public inbound access.
    eligible = base.get("locally_global_ip_candidates", [])
    outcome = "verification_required"
    if not eligible:
        outcome = "no_globally_routable_local_interface_address"
    return {
        "schema": 1,
        "incoming_reachable": "not_tested",
        "local_ip_signal": outcome,
        "public_ip_verified": False,
        "public_ipv4_echo": base["external_ipv4"],
        "public_ipv6_echo": base["external_ipv6"],
        "tailscale": ts,
        "recommendation": (
            "Mac Control's supported guided remote deployment is Tailscale Funnel. "
            "It provides public HTTPS without a public IP and does not require "
            "changes to default routes, existing VPN connections, or exit-node settings. "
            "CGNAT and inbound reachability cannot be determined from IP echo alone."
        ),
        "funnel_requires": [
            "Authenticated Tailscale client, MagicDNS and HTTPS on tailnet",
            "Owner authorization for funnel node attribute",
            "Existing Mac Control remote OAuth configuration and anonymous 401",
            "Explicit owner approval before opening a public HTTPS endpoint",
            "External-client test of HTTPS and real owner OAuth",
        ],
    }


def guide(*, language: str = "en") -> None:
    print(text(language, 'Mac Control remote connection (no verified public inbound IP/port):', 'Удалённое подключение Mac Control (публичный входящий IP/порт не подтверждён):'))
    print(text(language, '1. Confirm whether public IPv4/IPv6 with incoming HTTPS is actually reachable.', '1. Проверьте доступность публичного IPv4/IPv6 с входящим HTTPS.'))
    print(text(language, '   Public IP echo alone does not prove inbound access; CGNAT may exist.', '   Ответ сервиса определения IP не доказывает входящую доступность; возможен CGNAT.'))
    print(text(language, '2. Use the existing Tailscale app if installed (App Store or Standalone).', '2. Используйте установленное приложение Tailscale (App Store или Standalone).'))
    print(text(language, '   If absent, install the official macOS client:', '   Если его нет, установите официальный клиент для macOS:'))
    print("   https://tailscale.com/docs/install/mac")
    print(text(language, '3. Log in to Tailscale and approve macOS networking permissions.', '3. Войдите в Tailscale и подтвердите сетевые разрешения macOS.'))
    print(text(language, '   The installer detects the CLI inside Tailscale.app when not in PATH.', '   Установщик найдёт CLI внутри Tailscale.app, если его нет в PATH.'))
    print(text(language, '   Existing VPN connections, routes and Exit Node selections are untouched.', '   Существующие VPN, маршруты и выбор Exit Node не изменяются.'))
    print(text(language, '4. Enable MagicDNS / HTTPS and Funnel for this device in your tailnet.', '4. Включите MagicDNS / HTTPS и Funnel для этого устройства в вашей сети Tailscale.'))
    print(text(language, '   Tailscale prompts for web approval as needed (owner performs login).', '   При необходимости Tailscale запросит подтверждение в браузере (владелец входит сам).'))
    print(text(language, '5. Configure local owner OAuth (or existing GitHub OAuth) in Mac Control using the resulting', '5. Настройте локальный OAuth владельца (или существующий GitHub OAuth) в Mac Control для адреса:'))
    print(text(language, '   HTTPS origin: https://YOUR-DEVICE.YOUR-TAILNET.ts.net', '   HTTPS-адрес: https://YOUR-DEVICE.YOUR-TAILNET.ts.net'))
    print(text(language, '   callback: https://YOUR-DEVICE.YOUR-TAILNET.ts.net/auth/callback', '   Адрес возврата: https://YOUR-DEVICE.YOUR-TAILNET.ts.net/auth/callback'))
    print(text(language, "6. Start Mac Control's AUTHENTICATED loopback service on 127.0.0.1:3211.", '6. Запустите локальный сервис Mac Control С АВТОРИЗАЦИЕЙ на 127.0.0.1:3211.'))
    print(text(language, '7. Confirm unauthenticated /mcp requests return HTTP 401.', '7. Убедитесь, что запросы к /mcp без авторизации возвращают HTTP 401.'))
    print(text(language, "8. Run this guide's --enable-funnel with explicit owner consent.", '8. Запустите этот скрипт с --enable-funnel и явным подтверждением владельца.'))
    print(text(language, '   Underlying Tailscale CLI command: tailscale funnel --bg 3211', '   Используемая команда Tailscale CLI: tailscale funnel --bg 3211'))
    print(text(language, '9. Check tailscale funnel status, external HTTPS and actual owner OAuth.', '9. Проверьте tailscale funnel status, HTTPS из внешней сети и вход владельца через OAuth.'))
    print(text(language, '   Tailscale Serve is tailnet-only; Funnel is public HTTPS.', '   Tailscale Serve доступен только в сети Tailscale; Funnel предоставляет публичный HTTPS.'))
    print(text(language, '   DO NOT expose the unauthenticated DEV preview port 3111.', '   НЕ открывайте доступ к порту DEV-просмотра 3111 без авторизации.'))
    print(text(language, 'Docs: https://tailscale.com/docs/features/tailscale-funnel', 'Документация: https://tailscale.com/docs/features/tailscale-funnel'))
    print("      https://tailscale.com/docs/reference/tailscale-cli/funnel")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def funnel_tls_diagnostics(*, language: str = "ru") -> dict:
    """Check ACME HTTPS from this process without requesting a certificate."""
    directory = "https://acme-v02.api.letsencrypt.org/directory"
    reachable = False
    try:
        # Keep default TLS verification and this process's proxy behavior;
        # neither is evidence of the separate daemon's connectivity.
        opener = urllib.request.build_opener(_NoRedirect())
        request = urllib.request.Request(directory, headers={"Accept": "application/json"})
        with opener.open(request, timeout=8) as response:
            reachable = response.status == 200
    except urllib.error.HTTPError as exc:
        exc.close()
    except (OSError, ValueError):
        # Proxy/transport exceptions can contain credentials; never display them.
        pass
    print(text(language,
        "Let's Encrypt ACME HTTPS is reachable from the setup process." if reachable else
        "The setup process could not reach Let's Encrypt ACME HTTPS.",
        "HTTPS Let's Encrypt ACME доступен из процесса настройки." if reachable else
        "Из процесса настройки не удалось проверить доступ к HTTPS Let's Encrypt ACME."))
    print(text(language,
        "Tailscale may use a different network or proxy; this check does not verify daemon connectivity or certificate issuance.",
        "Tailscale может использовать другую сеть или прокси; эта проверка не подтверждает доступ из демона или выдачу сертификата."))
    print(text(language,
        "Check Tailscale logs for ACME/certificate errors and its TLS certificate status in the admin console. Verify daemon access to " + directory + ", then retry --setup.",
        "Проверьте журнал Tailscale на ошибки ACME/сертификата и статус TLS-сертификата в консоли администратора. Проверьте доступ демона к " + directory + ", затем повторите --setup."))
    print(text(language,
        "No certificate was requested and network settings were not changed.",
        "Сертификат не запрашивался, настройки сети не изменялись."))
    return {"status": "acme_reachable_from_setup" if reachable else "acme_unreachable_from_setup",
            "daemon_connectivity_verified": False}


def _oauth_guard(root: Path, *, language: str = "ru") -> dict:
    configured = check_oauth(root)
    # Probe this Mac directly: inherited proxy settings and redirects must not
    # substitute a remote issuer or authentication challenge for the loopback app.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    local = f"http://127.0.0.1:{PORT}"
    prefix = urlsplit(configured["public_url"]).path.rstrip("/")
    metadata_request = urllib.request.Request(
        local + "/.well-known/oauth-authorization-server" + prefix,
        headers={"Accept": "application/json"},
    )
    try:
        with opener.open(metadata_request, timeout=5) as response:
            payload = response.read(65537)
        if len(payload) > 65536:
            raise ValueError("OAuth metadata exceeds size limit")
        metadata = json.loads(payload)
        issuer = metadata.get("issuer") if isinstance(metadata, dict) else None
        # FastMCP serializes an origin issuer with a terminal slash. Normalize
        # that slash only; paths, queries and different origins remain unequal.
        if not isinstance(issuer, str) or issuer.rstrip("/") != configured["public_url"].rstrip("/"):
            raise ValueError("OAuth issuer does not match configured origin")
    except urllib.error.HTTPError as exc:
        exc.close()
        raise RuntimeError(text(language, 'Local OAuth metadata is unavailable; redirects are forbidden', 'Локальные OAuth metadata недоступны; перенаправления запрещены')) from None
    except (OSError, ValueError) as exc:
        raise RuntimeError(text(language, 'Could not verify the local OAuth issuer and metadata size', 'Не удалось проверить локальный OAuth issuer и размер metadata')) from exc
    request = urllib.request.Request(
        local + prefix + "/mcp", method="POST",
        headers={"Content-Type": "application/json"},
        data=b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
    )
    try:
        with opener.open(request, timeout=5) as response:
            status = response.status
            challenge = bool(response.headers.get("WWW-Authenticate"))
    except urllib.error.HTTPError as exc:
        try:
            status = exc.code
            challenge = bool(exc.headers.get("WWW-Authenticate"))
        finally:
            exc.close()
    except (urllib.error.URLError, OSError) as exc:
        raise RuntimeError(text(language, 'The authenticated local Mac Control server is unavailable', 'Локальный сервер Mac Control с авторизацией недоступен')) from exc
    if status != 401 or not challenge:
        raise RuntimeError(text(language, 'Publication blocked: the anonymous local MCP request did not return HTTP 401 with an OAuth challenge', 'Публикация запрещена: анонимный запрос к локальному MCP не вернул HTTP 401 с OAuth challenge'))
    return configured


def _publish_command(argv: list[str], *, language: str) -> subprocess.CompletedProcess:
    # First-time Funnel/HTTPS feature approval URLs must be visible while
    # waiting for the owner. Non-terminal output never receives this link.
    if setup_tailscale.interactive_terminal():
        return setup_tailscale.interactive_funnel(argv, language=language, timeout=300)
    return run(argv, timeout=50)


def _enable_shared_funnel(executable: str, hostname: str, prefix: str,
                          root: Path, configured: dict, *,
                          input_fn=input, language: str = "ru") -> dict:
    """Add only exact Mac Control handlers to an existing shared HTTPS:443.

    Authenticated loopback already passed _oauth_guard before entry.
    A conservative transactional rollback disables only paths attempted by
    this call, after reconfirming they're still owned by Mac Control.
    """
    desired = "https://" + hostname + prefix
    if configured["public_url"].rstrip("/") != desired:
        raise RuntimeError("Configured OAuth URL does not match the selected Funnel path")
    snapshot = publication_state(executable, hostname, language=language, prefix=prefix)
    if snapshot["status"] not in ("shared_available", "shared_partial", "shared_matching"):
        raise RuntimeError("Shared Funnel route is unsafe: " + snapshot.get("reason", "unknown"))
    report = {"public_url": desired, "port": PORT,
              "external_connectivity_verified": False,
              "github_oauth_login_verified": False, "oauth_login_verified": False}
    if snapshot["status"] == "shared_matching":
        return {**report, "status": "existing_shared_funnel_reused"}
    if not sys.stdin.isatty():
        raise RuntimeError("Interactive owner confirmation is required for shared Funnel publication")
    print(text(language,
        "Existing Funnel paths will remain unchanged; publish Mac Control routes under " + prefix + "?",
        "Существующие маршруты Funnel сохранятся; добавить маршруты Mac Control под " + prefix + "?"))
    if input_fn("Enter PUBLISH to add only Mac Control paths: ").strip().casefold() not in ("", "publish"):
        raise RuntimeError("Owner did not approve shared Funnel publication")
    verified = _oauth_guard(root, language=language)
    if (verified["public_url"].rstrip("/") != desired or
            owner_identity(verified) != owner_identity(configured)):
        raise RuntimeError("OAuth configuration changed before publication")
    current = publication_state(executable, hostname, language=language, prefix=prefix)
    if (current["status"] not in ("shared_available", "shared_partial", "shared_matching")
            or not compare_preserved(snapshot, current)
            or set(snapshot["already_present"]) != set(current["already_present"])):
        raise RuntimeError("Shared Funnel changed before publication; no changes made")
    added = []
    attempted = []
    try:
        for path in current["missing"]:
            # Check between mutations: another process may have modified
            # the shared Funnel after our last route was installed.
            state = publication_state(executable, hostname, language=language, prefix=prefix)
            if (state["status"] not in ("shared_available", "shared_partial")
                    or not compare_preserved(snapshot, state)
                    or path not in state["missing"]):
                raise RuntimeError("Concurrent Funnel change detected")
            attempted.append(path)
            command = [executable, "funnel", "--bg", "--yes", "--https=443",
                       "--set-path=" + path, backend_for(path)]
            outcome = _publish_command(command, language=language)
            if outcome.returncode:
                raise RuntimeError("Tailscale could not add the requested route")
            state = publication_state(executable, hostname, language=language, prefix=prefix)
            if (state["status"] not in ("shared_partial", "shared_matching")
                    or not compare_preserved(snapshot, state)
                    or path not in state["already_present"]):
                raise RuntimeError("Cannot verify shared Funnel after adding route")
            added.append(path)
        final = publication_state(executable, hostname, language=language, prefix=prefix)
        if final["status"] != "shared_matching" or not compare_preserved(snapshot, final):
            raise RuntimeError("Shared Funnel did not reach verified expected state")
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        rollback_errors = []
        for path in reversed(attempted):
            try:
                state = publication_state(executable, hostname, language=language, prefix=prefix)
                if path not in state.get("already_present", []):
                    # The failed command may not have installed its route.
                    continue
                if (state["status"] not in ("shared_partial", "shared_matching")
                        or not compare_preserved(snapshot, state)):
                    # Never remove a route after unrelated state changed;
                    # report incomplete rollback, rather than false success.
                    rollback_errors.append(path)
                    continue
                off = run([executable, "funnel", "--https=443",
                           "--set-path=" + path, "off"], timeout=50)
                if off.returncode:
                    rollback_errors.append(path)
                    continue
                post_off = publication_state(executable, hostname, language=language,
                                             prefix=prefix)
                if (post_off["status"] not in ("shared_available", "shared_partial")
                        or path in post_off["already_present"]
                        or not compare_preserved(snapshot, post_off)):
                    rollback_errors.append(path)
            except (OSError, RuntimeError, subprocess.TimeoutExpired):
                rollback_errors.append(path)
        if rollback_errors:
            raise RuntimeError("Shared Funnel publication failed; own route rollback incomplete") from exc
        raise RuntimeError("Shared Funnel publication failed; only newly added routes were rolled back") from exc
    return {**report, "status": "shared_funnel_published",
            "added_routes": added, "preserved_routes_sha256": snapshot["unrelated_routes_sha256"]}


def enable_funnel(root: Path, *, input_fn=input, language: str = "ru") -> dict:
    executable = tailscale_cli()
    ts = tailscale_state()
    executable = ts.get("cli_path") or executable
    if not executable or not ts.get("logged_in"):
        raise RuntimeError(text(language, 'Install Tailscale and sign in to your account first', 'Сначала установите Tailscale и войдите в свою учётную запись'))
    hostname = ts.get("device_dns_name", "")
    if not hostname.endswith(".ts.net"):
        raise RuntimeError(text(language, 'The Tailscale device domain name is unavailable; configure MagicDNS and HTTPS', 'Доменное имя устройства Tailscale недоступно; настройте MagicDNS и HTTPS'))
    configured = _oauth_guard(root, language=language)
    prefix = urlsplit(configured["public_url"]).path.rstrip("/")
    if prefix:
        return _enable_shared_funnel(executable, hostname, prefix, root,
                                     configured, input_fn=input_fn, language=language)
    expected = "https://" + hostname
    if configured["public_url"].rstrip("/") != expected:
        raise RuntimeError(text(language, 'The OAuth HTTPS URL does not match the Tailscale device URL', 'HTTPS-адрес в настройках OAuth не совпадает с адресом устройства Tailscale'))
    existing = publication_state(executable, hostname, language=language)
    if existing["status"] not in ("empty", "existing_matching"):
        raise RuntimeError(text(language, 'Refusing to change the existing Funnel/Serve configuration: ', 'Отказ от изменения существующей конфигурации Funnel/Serve: ') + existing["reason"])
    report = {
        "public_url": expected,
        "port": PORT,
        "external_connectivity_verified": False,
        "github_oauth_login_verified": False, "oauth_login_verified": False,
        "next": text(language, 'Check tailscale funnel status and public OAuth from an external MCP client', 'Проверьте tailscale funnel status и публичный OAuth из внешнего MCP-клиента'),
    }
    if existing["status"] == "existing_matching":
        return {**report, "status": "existing_funnel_reused"}
    if not sys.stdin.isatty():
        raise RuntimeError(text(language, 'Interactive owner confirmation in Terminal is required', 'Нужно интерактивное подтверждение владельца в Терминале'))
    print(text(language, 'WARNING: Funnel will publish the authenticated Mac Control HTTP service on the internet.', 'ВНИМАНИЕ: Funnel опубликует в интернете HTTP-сервис Mac Control, защищённый авторизацией.'))
    print(text(language, 'Public HTTPS URL:', 'Публичный HTTPS-адрес:'), expected)
    print(text(language, 'Allowed account IDs:', 'ID разрешённых учётных записей:'), ", ".join(owner_identity(configured)[1]))
    if input_fn(text(language, 'Enter PUBLISH to enable public HTTPS through Funnel on this Mac: ', 'Введите PUBLISH, чтобы включить публичный HTTPS через Funnel на этом Mac: ')).strip().casefold() not in ("", "publish"):
        raise RuntimeError(text(language, 'The owner did not confirm internet publication', 'Владелец не подтвердил публикацию в интернете'))
    current_oauth = _oauth_guard(root, language=language)
    if (current_oauth["public_url"].rstrip("/") != expected or
            owner_identity(current_oauth) != owner_identity(configured)):
        raise RuntimeError(text(language, 'The OAuth origin or allowed owners changed while waiting; publication is blocked', 'OAuth origin или разрешённые владельцы изменились за время ожидания; публикация запрещена'))
    # The owner may spend time reviewing; do not overwrite routes created then.
    current = publication_state(executable, hostname, language=language)
    if current["status"] == "existing_matching":
        return {**report, "status": "existing_funnel_reused"}
    if current["status"] != "empty":
        raise RuntimeError(text(language, 'The Funnel/Serve configuration changed while waiting for confirmation; no changes were made', 'Конфигурация Funnel/Serve изменилась за время ожидания подтверждения; изменения не внесены'))
    try:
        outcome = _publish_command([executable, "funnel", "--bg", str(PORT)], language=language)
        command_uncertain = outcome.returncode != 0
    except (OSError, RuntimeError, subprocess.TimeoutExpired):
        command_uncertain = True
    # A CLI error/timeout can occur after publication. Always reconcile the
    # exact owner-authenticated route, never blindly retry or reset the funnel.
    verified = publication_state(executable, hostname, language=language)
    if verified["status"] != "existing_matching":
        raise RuntimeError(text(language, 'Could not verify the Funnel configuration after publication; check its status manually', 'Не удалось проверить конфигурацию Funnel после публикации; проверьте состояние вручную'))
    return {**report, "status": "funnel_command_succeeded",
            "command_outcome_uncertain_reconciled": command_uncertain}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--language", choices=("en", "ru"), default=detect_language(),
                        help="Language for interactive setup (defaults to system language)")
    choices = parser.add_mutually_exclusive_group(required=True)
    choices.add_argument("--diagnose", action="store_true")
    choices.add_argument("--guide", action="store_true")
    choices.add_argument("--guided", action="store_true",
                         help="Interactive read-only remote HTTPS selection and Tailscale checks")
    choices.add_argument("--enable-funnel", action="store_true")
    parser.add_argument("--network", action="store_true",
                        help="Opt in to external IP echo lookups for diagnostics")
    args = parser.parse_args()
    if args.guide:
        guide(language=args.language)
    else:
        if args.guided:
            report = guided_network(args.root, network=True, language=args.language)
        else:
            report = enable_funnel(args.root, language=args.language) if args.enable_funnel else diagnose(network=args.network)
        print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print("Mac Control network setup failed:", type(exc).__name__,
              str(exc) if isinstance(exc, (RuntimeError, ValueError)) else "",
              file=sys.stderr)
        raise SystemExit(1)
