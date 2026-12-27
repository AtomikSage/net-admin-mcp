# net-admin-mcp

[![net-admin-mcp MCP server - quality and maintenance score on Glama](https://glama.ai/mcp/servers/AtomikSage/net-admin-mcp/badges/card.svg?v=1.4.0)](https://glama.ai/mcp/servers/AtomikSage/net-admin-mcp)
[![Net Admin MCP server](https://mcprush.com/badge/net-admin-mcp/card.svg)](https://mcprush.com/to/net-admin-mcp?ref=badge)

[![CI](https://github.com/AtomikSage/net-admin-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/AtomikSage/net-admin-mcp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg)](https://github.com/AtomikSage/net-admin-mcp)
[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/atomiksage/net-admin-mcp)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-atomiksage-net-admin-mcp-34f06bb0/badge.svg)](https://www.tensorblock.co/mcp/servers/github-atomiksage-net-admin-mcp-34f06bb0)

**MCP server that gives AI agents real network-diagnostics powers.** Ping, port checks and scans, DNS queries and provider benchmarks, speed test, SSL certificate inspection, traceroute, subnet discovery, HTTP checks, WHOIS, Wake-on-LAN and more - all through the Model Context Protocol. Single Python file, **zero dependencies**, standard library only.

**Cross-platform core** (Windows / Linux / macOS) + extra Wi-Fi and adapter tools on Windows.

Works with Claude Desktop, Cursor, and any MCP-compatible client.

## Why

AI agents can write code, but when a user asks "is the site down or is it me?", "which DNS is fastest here?" or "what's on my network?" - they need real network tools. This server gives them 34 diagnostics that run in milliseconds and require nothing but Python 3.10+.

## Tools (34)

| Tool | What it does |
|---|---|
| `ping_host` | ping any host with latency stats |
| `port_check` | is a single TCP port open (with latency) |
| `port_watch` | bounded blocking watch of a TCP port: logs open<->closed transitions during a deploy/restart |
| `port_scan` | threaded port-range scan (up to 5000 ports) |
| `public_ip` | external IP, ISP, location |
| `speed_test` | real download speed via Cloudflare edge |
| `dns_test` | latency benchmark of public DNS providers |
| `dns_lookup` | raw DNS queries: A/AAAA/MX/TXT/NS/CNAME/SOA/PTR via any resolver |
| `dns_propagation` | resolve a name via 8 public resolvers in parallel and compare answers |
| `reverse_dns` | PTR record for an IP |
| `traceroute` | hop-by-hop path with latencies |
| `http_check` | URL status, response time, headers, redirects |
| `http_benchmark` | N requests: latency min/p50/p95/max/mean, success rate, status codes |
| `ssl_check` | TLS certificate: issuer, expiry, days left, SAN |
| `subnet_scan` | discover alive hosts on the LAN (auto-detects subnet) |
| `arp_table` | local ARP cache: IP, MAC, vendor by OUI, dynamic/static |
| `mdns_discover` | discover mDNS/Bonjour services (printers, AirPlay, Chromecast, HTTP) on the local network - no scanning |
| `wake_on_lan` | magic packet to wake a PC |
| `ip_info` | geolocate any IP: ISP, city, coordinates |
| `network_interfaces` | local IPs + primary outbound IP |
| `net_quality` | packet loss + jitter + verdict for gaming/calls |
| `banner_grab` | fingerprint a service on an open port |
| `whois` | domain/IP ownership, registrar, dates |
| `wifi_scan` | nearby Wi-Fi networks: SSID, signal, channels (Windows + macOS, see note below) |
| `wifi_passwords` 🪟 | recover saved Wi-Fi passwords |
| `network_info` 🪟 | full adapter config (ipconfig /all) |
| `open_ports` | listening ports with owning PID |
| `active_connections` | live ESTABLISHED TCP connections grouped by process (PID + name) |
| `route_table` | IPv4 routing table with the default route marked |
| `firewall_status` | firewall on/off per profile (netsh / ufw / iptables / socketfilterfw) |
| `set_dns` 🪟 | set adapter DNS servers |
| `flush_dns` | flush DNS cache |
| `http_security_headers` | grade a site's HTTP security headers (HSTS, CSP, X-Frame-Options, ...) with an A-F verdict |
| `email_dns_health` | domain email security: MX list, SPF (detects duplicate-SPF misconfig), DMARC |

🪟 = Windows-only; everything else runs on Windows, Linux and macOS.

Note: `wifi_scan` now also supports macOS via the legacy `airport -s` utility with a `wdutil info` fallback - but modern macOS (15+) removed `airport`, and without sudo `wdutil` only exposes the CURRENT network, not a full scan.

## Install

1. Download `net_admin_mcp.py`
2. Add to your MCP client config. For **Claude Desktop** (`%APPDATA%\Claude\claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "net-admin": {
      "command": "python",
      "args": ["C:/path/to/net_admin_mcp.py"]
    }
  }
}
```

For **Cursor** (`~/.cursor/mcp.json`) the same block goes under `"mcpServers"`.

3. Restart the client. Done - the agent now has 34 network tools.

## Examples

Ask your agent:

- "Is github.com down or is it my connection?" -> `http_check` + `ping_host` + `net_quality`
- "Which DNS is fastest for me?" -> `dns_test`, then `set_dns` to apply
- "What devices are on my network?" -> `subnet_scan`, then `port_scan` on anything interesting
- "When does our cert expire?" -> `ssl_check`
- "Who owns this suspicious IP?" -> `ip_info` + `reverse_dns` + `whois`
- "Has my DNS change propagated yet?" -> `dns_propagation`
- "What devices has this machine been talking to?" -> `arp_table`
- "What is this PC connected to right now?" -> `active_connections`
- "Is the firewall on? Which gateway does my traffic use?" -> `firewall_status` + `route_table`
- "Is this API endpoint slow?" -> `http_benchmark`
- "I forgot my Wi-Fi password" -> `wifi_passwords`

## Safety

Read-only by default: 31 of 34 tools change nothing on the system. The three mutating tools (`set_dns`, `flush_dns`, `wake_on_lan`) are idempotent and marked with MCP annotations. All scanning tools have built-in limits (threads, deadlines, caps).

## Related projects

- [win-admin-mcp](https://github.com/AtomikSage/win-admin-mcp) - sister MCP server for Windows system administration: services, startup apps, hosts file, temp cleanup, processes and full PowerShell (28 tools).

---

# net-admin-mcp (RU)

**MCP-сервер, который даёт AI-агентам настоящие сетевые инструменты диагностики.** Пинг, проверка и сканирование портов, DNS-запросы и тест провайдеров, замер скорости, проверка SSL-сертификатов, трассировка, обнаружение устройств в сети, HTTP-проверки, WHOIS, Wake-on-LAN и многое другое. Один Python-файл, **ноль зависимостей**, только стандартная библиотека.

**Кроссплатформенное ядро** (Windows / Linux / macOS) + Wi-Fi и адаптеры на Windows.

## Установка

1. Скачайте `net_admin_mcp.py`
2. Добавьте в конфиг клиента (пример для Claude Desktop выше в английской части)
3. Перезапустите клиент - у агента появилось 34 сетевых инструмента

## Инструменты (34)

| Инструмент | Что делает |
|---|---|
| `ping_host` | пинг любого хоста со статистикой задержек |
| `port_check` | открыт ли один TCP-порт (с задержкой) |
| `port_watch` | ограниченное по времени наблюдение за TCP-портом: фиксирует переходы открыт<->закрыт во время деплоя/перезапуска |
| `port_scan` | многопоточное сканирование диапазона портов (до 5000) |
| `public_ip` | внешний IP, провайдер, геолокация |
| `speed_test` | реальная скорость загрузки через Cloudflare |
| `dns_test` | замер задержки публичных DNS-провайдеров |
| `dns_lookup` | сырые DNS-запросы: A/AAAA/MX/TXT/NS/CNAME/SOA/PTR через любой резолвер |
| `dns_propagation` | резолв имени через 8 публичных резолверов и сравнение ответов |
| `reverse_dns` | PTR-запись для IP |
| `traceroute` | путь по хопам с задержками |
| `http_check` | статус URL, время ответа, заголовки, редиректы |
| `http_benchmark` | N запросов: min/p50/p95/max/mean, успешность, коды статусов |
| `ssl_check` | TLS-сертификат: издатель, срок, дни до истечения, SAN |
| `subnet_scan` | поиск живых хостов в локальной сети |
| `arp_table` | локальный ARP-кэш: IP, MAC, вендор по OUI |
| `mdns_discover` | обнаружение mDNS/Bonjour-сервисов (принтеры, AirPlay, Chromecast, HTTP) в локальной сети без сканирования |
| `wake_on_lan` | magic-пакет для пробуждения ПК |
| `ip_info` | геолокация любого IP: провайдер, город, координаты |
| `network_interfaces` | локальные IP + основной исходящий IP |
| `net_quality` | потери пакетов + джиттер + вердикт для игр/звонков |
| `banner_grab` | определение сервиса на открытом порту |
| `whois` | владелец домена/IP, регистратор, даты |
| `wifi_scan` | Wi-Fi сети поблизости: SSID, сигнал, каналы (Windows + macOS, см. заметку ниже) |
| `wifi_passwords` 🪟 | восстановление сохранённых паролей Wi-Fi |
| `network_info` 🪟 | полная конфигурация адаптеров (ipconfig /all) |
| `open_ports` | слушающие порты с PID процесса |
| `active_connections` | активные ESTABLISHED TCP-соединения по процессам |
| `route_table` | таблица маршрутизации IPv4 с отметкой шлюза по умолчанию |
| `firewall_status` | состояние фаервола по профилям |
| `set_dns` 🪟 | установка DNS-серверов на адаптере |
| `flush_dns` | сброс DNS-кэша |
| `http_security_headers` | оценка security-заголовков сайта (HSTS, CSP, X-Frame-Options, ...) с вердиктом A-F |
| `email_dns_health` | почтовая безопасность домена: MX, SPF (ловит дубли SPF-записей), DMARC |

🪟 = только Windows; остальное работает на Windows, Linux и macOS.

Заметка: `wifi_scan` теперь поддерживает macOS через устаревшую утилиту `airport -s` с запасным вариантом `wdutil info` — но в современных macOS (15+) `airport` удалён, а `wdutil` без sudo показывает только ТЕКУЩУЮ сеть, а не полный скан.

## Примеры запросов

- «Сайт лежит или у меня интернет?» -> `http_check` + `ping_host` + `net_quality`
- «Какой DNS быстрее у меня?» -> `dns_test`, затем `set_dns`
- «Кто в моей сети?» -> `subnet_scan`
- «Когда истекает сертификат?» -> `ssl_check`
- «Обновились ли DNS-записи после смены?» -> `dns_propagation`
- «С какими устройствами общался этот компьютер?» -> `arp_table`
- «С чем этот компьютер соединён прямо сейчас?» -> `active_connections`
- «Фаервол включён? Через какой шлюз идёт трафик?» -> `firewall_status` + `route_table`
- «API отвечает медленно?» -> `http_benchmark`
- «Забыл пароль от Wi-Fi» -> `wifi_passwords`

## Безопасность

31 из 34 инструментов - только чтение. Три изменяющих (`set_dns`, `flush_dns`, `wake_on_lan`) идемпотентны и помечены MCP-аннотациями. Все сканеры имеют встроенные лимиты.

## License

MIT
