# -*- coding: utf-8 -*-
"""
net-admin-mcp — MCP server giving AI agents network diagnostics powers.
Ping, port checks, DNS, speed test, SSL certs, traceroute, subnet scan,
HTTP checks, Wake-on-LAN and more — via JSON-RPC 2.0 over stdio
(protocol 2024-11-05). Single file, standard library only. No dependencies.

Core tools are cross-platform (Windows/Linux/macOS).
Wi-Fi and adapter tools are Windows-only.

Claude Desktop config (%APPDATA%\\Claude\\claude_desktop_config.json):
{
  "mcpServers": {
    "net-admin": {
      "command": "python",
      "args": ["C:\\path\\to\\net_admin_mcp.py"]
    }
  }
}
"""
import json
import math
import os
import platform
import re
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

IS_WINDOWS = os.name == "nt"

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "net-admin-mcp"
SERVER_VERSION = "1.4.0"


def require_windows():
    if not IS_WINDOWS:
        raise RuntimeError("Этот инструмент доступен только на Windows")


# --------------------------------------------------------------------------- #
#  helpers
# --------------------------------------------------------------------------- #
def _decode(raw):
    """Decode console output: UTF-8 first, then OEM (cp866), then ANSI (cp1251)."""
    for enc in ("utf-8", "cp866", "cp1251"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def run_hidden(args, timeout=60):
    """Run a console command without flashing a window; return stdout."""
    r = subprocess.run(
        args, capture_output=True, timeout=timeout,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return _decode(r.stdout), _decode(r.stderr), r.returncode


def text_result(text):
    return {"content": [{"type": "text", "text": text}]}


def err_result(text):
    return {"content": [{"type": "text", "text": "Ошибка: " + text}], "isError": True}


def _http_json(url, timeout=10):
    req = urllib.request.Request(url, headers={"User-Agent": "net-admin-mcp"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


# --------------------------------------------------------------------------- #
#  DNS wire helpers (no dependencies)
# --------------------------------------------------------------------------- #
_DNS_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28}


def _dns_query(name, qtype, server="8.8.8.8", timeout=5):
    """Minimal raw DNS query over UDP. Returns list of answer strings."""
    tid = os.urandom(2)
    flags = b"\x01\x00"
    header = tid + flags + b"\x00\x01\x00\x00\x00\x00\x00\x00"
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    question = qname + struct.pack(">HH", _DNS_TYPES.get(qtype.upper(), 1), 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(header + question, (server, 53))
        data, _ = sock.recvfrom(4096)
    finally:
        sock.close()
    if data[2] & 0x80 == 0 and (data[3] & 0x0F) != 0:
        raise RuntimeError(f"DNS ошибка RCODE={data[3] & 0x0F}")
    ancount = struct.unpack(">H", data[6:8])[0]
    offset = len(header) + len(question)

    def read_name(data, off):
        labels = []
        jumped = False
        end = off
        while True:
            ln = data[off]
            if ln == 0:
                if not jumped:
                    end = off + 1
                break
            if ln & 0xC0 == 0xC0:
                ptr = struct.unpack(">H", data[off:off + 2])[0] & 0x3FFF
                if not jumped:
                    end = off + 2
                off = ptr
                jumped = True
                continue
            off += 1
            labels.append(data[off:off + ln].decode("utf-8", "replace"))
            off += ln
        return ".".join(labels), end

    answers = []
    for _ in range(ancount):
        _, offset = read_name(data, offset)
        rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[offset:offset + 10])
        offset += 10
        rdata_off = offset
        rdata = data[offset:offset + rdlen]
        offset += rdlen
        if rtype == 1 and rdlen == 4:
            answers.append(socket.inet_ntoa(rdata))
        elif rtype == 28 and rdlen == 16:
            answers.append(socket.inet_ntop(socket.AF_INET6, rdata))
        elif rtype in (2, 5, 12):
            nm, _ = read_name(data, rdata_off)
            answers.append(nm)
        elif rtype == 15:
            pref = struct.unpack(">H", rdata[:2])[0]
            nm, _ = read_name(data, rdata_off + 2)
            answers.append(f"{pref} {nm}")
        elif rtype == 16:
            txts = []
            i = 0
            while i < len(rdata):
                ln = rdata[i]
                txts.append(rdata[i + 1:i + 1 + ln].decode("utf-8", "replace"))
                i += 1 + ln
            answers.append(" ".join(txts))
        elif rtype == 6:
            nm, after = read_name(data, rdata_off)
            answers.append(nm)
        else:
            answers.append(f"(type {rtype}) {rdata.hex()[:60]}")
    return answers


# --------------------------------------------------------------------------- #
#  tools implementation
# --------------------------------------------------------------------------- #
def tool_ping_host(args):
    host = args.get("host", "").strip()
    if not host:
        return err_result("Укажите host")
    count = int(args.get("count", 4))
    count = max(1, min(count, 20))
    cmd = ["ping", "-n" if IS_WINDOWS else "-c", str(count), host]
    if not IS_WINDOWS:
        cmd += ["-W", "2"]
    out, err, code = run_hidden(cmd, timeout=count * 3 + 15)
    if code != 0 and not out.strip():
        return err_result(f"Хост {host} недоступен: {err.strip()[:200]}")
    return text_result(out.strip())


def tool_port_check(args):
    host = args.get("host", "").strip()
    port = int(args.get("port", 0))
    if not host or not port:
        return err_result("Нужны host и port")
    timeout = float(args.get("timeout", 5))
    t0 = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            dt = (time.time() - t0) * 1000
            return text_result(f"{host}:{port} — ОТКРЫТ ({dt:.0f} мс)")
    except socket.timeout:
        return text_result(f"{host}:{port} — таймаут ({timeout:.0f} с), порт закрыт или фильтруется")
    except OSError as e:
        return text_result(f"{host}:{port} — закрыт ({e})")


def tool_port_scan(args):
    host = args.get("host", "").strip()
    if not host:
        return err_result("Укажите host")
    start = int(args.get("start", 1))
    end = int(args.get("end", 1024))
    end = min(end, start + 5000, 65535)
    timeout = float(args.get("timeout", 0.5))
    open_ports = []
    lock = threading.Lock()

    def check(p):
        try:
            with socket.create_connection((host, p), timeout=timeout):
                with lock:
                    open_ports.append(p)
        except OSError:
            pass

    threads = []
    deadline = time.time() + 120
    for p in range(start, end + 1):
        if time.time() > deadline:
            break
        t = threading.Thread(target=check, args=(p,), daemon=True)
        t.start()
        threads.append(t)
        while threading.active_count() > 200:
            time.sleep(0.01)
    for t in threads:
        t.join(timeout=timeout + 1)
    open_ports.sort()
    if not open_ports:
        return text_result(f"{host}: открытых портов в диапазоне {start}-{end} не найдено")
    return text_result(f"{host}: открытые порты ({len(open_ports)}):\n" +
                       ", ".join(str(p) for p in open_ports))


def tool_public_ip(args=None):
    d = None
    errors = []
    for url in ("https://ipinfo.io/json", "https://ifconfig.me/all.json"):
        try:
            d = _http_json(url)
            break
        except Exception as e:
            errors.append(f"{url}: {e}")
    if d is None:
        try:
            req = urllib.request.Request("https://api.ipify.org", headers={"User-Agent": "curl/8"})
            with urllib.request.urlopen(req, timeout=10) as r:
                ip = r.read().decode("utf-8").strip()
            return text_result(f"IP: {ip}\n(детали провайдера недоступны)")
        except Exception as e:
            return err_result(f"Не удалось определить внешний IP: {e}")
    lines = [f"IP: {d.get('ip', '?')}",
             f"Провайдер: {d.get('org', d.get('asn_org', '?'))}",
             f"Локация: {d.get('city', '?')}, {d.get('region', '?')}, {d.get('country', '?')}",
             f"Хостнейм: {d.get('hostname', '?')}"]
    return text_result("\n".join(lines))


def tool_speed_test(args):
    mb = int(args.get("mb", 25))
    mb = max(5, min(mb, 200))
    url = f"https://speed.cloudflare.com/__down?bytes={mb * 1024 * 1024}"
    req = urllib.request.Request(url, headers={"User-Agent": "net-admin-mcp"})
    t0 = time.time()
    got = 0
    try:
        with urllib.request.urlopen(req, timeout=90) as r:
            while True:
                chunk = r.read(65536)
                if not chunk:
                    break
                got += len(chunk)
    except Exception as e:
        return err_result(f"Тест не удался: {e}")
    dt = time.time() - t0
    if dt <= 0:
        return err_result("Слишком быстро для замера")
    return text_result(f"Скачано: {got / (1024**2):.1f} MB за {dt:.1f} с\n"
                       f"Скорость: {got * 8 / dt / 1_000_000:.1f} Мбит/с (download)")


def tool_dns_test(args=None):
    providers = [
        ("Cloudflare", "1.1.1.1"), ("Google", "8.8.8.8"),
        ("Quad9", "9.9.9.9"), ("AdGuard", "94.140.14.14"),
    ]
    domain = "github.com"
    results = {}

    def worker(name, server):
        times = []
        for _ in range(3):
            t0 = time.time()
            try:
                _dns_query(domain, "A", server=server, timeout=3)
                times.append((time.time() - t0) * 1000)
            except Exception:
                pass
        results[name] = (server, times)

    threads = [threading.Thread(target=worker, args=(n, s)) for n, s in providers]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=12)
    lines = ["Скорость ответа DNS-провайдеров (среднее из 3 запросов):"]
    for name, server in providers:
        srv, times = results.get(name, (server, []))
        if times:
            lines.append(f"  {name:12} ({srv:15}) — {sum(times) / len(times):.0f} мс")
        else:
            lines.append(f"  {name:12} ({srv:15}) — недоступен")
    return text_result("\n".join(lines))


def tool_dns_lookup(args):
    domain = args.get("domain", "").strip()
    if not domain:
        return err_result("Укажите domain")
    qtype = (args.get("type") or "A").upper()
    if qtype not in _DNS_TYPES:
        return err_result(f"Тип {qtype} не поддерживается ({', '.join(_DNS_TYPES)})")
    server = args.get("server", "8.8.8.8")
    try:
        answers = _dns_query(domain, qtype, server=server)
    except Exception as e:
        return err_result(f"Запрос не удался: {e}")
    if not answers:
        return text_result(f"{domain} ({qtype}): записей нет")
    return text_result(f"{domain} ({qtype} via {server}):\n" + "\n".join("  " + a for a in answers))


def tool_reverse_dns(args):
    ip = args.get("ip", "").strip()
    if not ip:
        return err_result("Укажите ip")
    try:
        name, aliases, _ = socket.gethostbyaddr(ip)
    except (socket.herror, socket.gaierror) as e:
        return text_result(f"{ip}: PTR-запись не найдена ({e})")
    out = f"{ip} -> {name}"
    if aliases:
        out += "\nАлиасы: " + ", ".join(aliases)
    return text_result(out)


def tool_traceroute(args):
    host = args.get("host", "").strip()
    if not host:
        return err_result("Укажите host")
    hops = int(args.get("max_hops", 20))
    if IS_WINDOWS:
        cmd = ["tracert", "-h", str(hops), "-w", "1000", host]
    else:
        cmd = ["traceroute", "-m", str(hops), "-w", "1", host]
    out, err, code = run_hidden(cmd, timeout=hops * 5 + 30)
    if code != 0 and not out.strip():
        return err_result(f"Трассировка не удалась: {err.strip()[:300]}")
    return text_result(out.strip()[:6000])


def tool_http_check(args):
    url = args.get("url", "").strip()
    if not url:
        return err_result("Укажите url")
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    req = urllib.request.Request(url, headers={"User-Agent": "net-admin-mcp"}, method="GET")
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            dt = (time.time() - t0) * 1000
            body = r.read(2048)
            lines = [f"URL: {r.geturl()}",
                     f"Статус: {r.status} {r.reason}",
                     f"Время ответа: {dt:.0f} мс",
                     "Заголовки:"]
            for k, v in list(r.headers.items())[:15]:
                lines.append(f"  {k}: {v}")
            lines.append(f"Тело (первые байты): {len(body)} байт получено")
            return text_result("\n".join(lines))
    except urllib.error.HTTPError as e:
        dt = (time.time() - t0) * 1000
        return text_result(f"URL: {url}\nСтатус: {e.code} {e.reason}\nВремя ответа: {dt:.0f} мс")
    except Exception as e:
        return err_result(f"Запрос не удался: {e}")


def tool_ssl_check(args):
    host = args.get("host", "").strip()
    port = int(args.get("port", 443))
    if not host:
        return err_result("Укажите host")
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
    except ssl.SSLCertVerificationError as e:
        return text_result(f"{host}:{port} — ПРОБЛЕМА С СЕРТИФИКАТОМ: {e}")
    except Exception as e:
        return err_result(f"TLS-подключение не удалось: {e}")
    not_after = cert.get("notAfter", "")
    exp = time.strptime(not_after, "%b %d %H:%M:%S %Y %Z") if not_after else None
    days_left = int((time.mktime(exp) - time.time()) / 86400) if exp else -1
    issuer = dict(x[0] for x in cert.get("issuer", []))
    subject = dict(x[0] for x in cert.get("subject", []))
    sans = [v for t, v in cert.get("subjectAltName", []) if t == "DNS"][:10]
    lines = [f"{host}:{port}",
             f"Издатель: {issuer.get('organizationName', '?')} ({issuer.get('commonName', '?')})",
             f"Субъект: {subject.get('commonName', '?')}",
             f"Действует до: {not_after} (осталось {days_left} дн.)",
             f"SAN: {', '.join(sans) if sans else '—'}"]
    if 0 <= days_left <= 30:
        lines.append(f"⚠ Сертификат истекает через {days_left} дн.!")
    return text_result("\n".join(lines))


def tool_subnet_scan(args):
    subnet = args.get("subnet", "").strip()
    if not subnet:
        # автодетект своей подсети
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            subnet = ".".join(local_ip.split(".")[:3]) + ".0/24"
        except OSError:
            return err_result("Не удалось определить локальную подсеть, укажите subnet")
    base = subnet.split("/")[0].rsplit(".", 1)[0]
    alive = []
    lock = threading.Lock()
    ping_flag = "-n" if IS_WINDOWS else "-c"
    wait_flag = ["-w", "300"] if IS_WINDOWS else ["-W", "1"]

    def probe(i):
        ip = f"{base}.{i}"
        r = subprocess.run(["ping", ping_flag, "1"] + wait_flag + [ip],
                           capture_output=True, timeout=3,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if r.returncode == 0:
            with lock:
                alive.append(ip)

    threads = []
    for i in range(1, 255):
        t = threading.Thread(target=probe, args=(i,), daemon=True)
        t.start()
        threads.append(t)
        while threading.active_count() > 64:
            time.sleep(0.02)
    for t in threads:
        t.join(timeout=4)
    alive.sort(key=lambda x: int(x.rsplit(".", 1)[1]))
    lines = [f"Подсеть {subnet}: живых хостов {len(alive)} из 254"]
    for ip in alive:
        try:
            nm = socket.gethostbyaddr(ip)[0]
            lines.append(f"  {ip:16} {nm}")
        except (socket.herror, socket.gaierror):
            lines.append(f"  {ip}")
    return text_result("\n".join(lines))


def tool_wake_on_lan(args):
    mac = args.get("mac", "").replace("-", ":").strip()
    if not mac:
        return err_result("Укажите mac")
    broadcast = args.get("broadcast", "255.255.255.255")
    port = int(args.get("port", 9))
    try:
        mac_bytes = bytes.fromhex(mac.replace(":", ""))
    except ValueError:
        return err_result("Неверный формат MAC (нужно aa:bb:cc:dd:ee:ff)")
    packet = b"\xff" * 6 + mac_bytes * 16
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    try:
        sock.sendto(packet, (broadcast, port))
    finally:
        sock.close()
    return text_result(f"Magic packet отправлен на {mac} через {broadcast}:{port}")


def tool_ip_info(args):
    ip = args.get("ip", "").strip()
    url = f"https://ipinfo.io/{ip}/json" if ip else "https://ipinfo.io/json"
    try:
        d = _http_json(url)
    except Exception as e:
        return err_result(f"Не удалось получить данные: {e}")
    if "bogon" in d or d.get("ip") is None:
        return text_result(f"{ip}: приватный/серый адрес, геоданных нет")
    lines = [f"IP: {d.get('ip', '?')}",
             f"Провайдер: {d.get('org', '?')}",
             f"Локация: {d.get('city', '?')}, {d.get('region', '?')}, {d.get('country', '?')}",
             f"Координаты: {d.get('loc', '?')}",
             f"Хостнейм: {d.get('hostname', '?')}",
             f"Часовой пояс: {d.get('timezone', '?')}"]
    return text_result("\n".join(lines))


def tool_network_interfaces(args=None):
    lines = []
    hostname = socket.gethostname()
    lines.append(f"Хост: {hostname}")
    seen = set()
    try:
        for info in socket.getaddrinfo(hostname, None):
            fam, _, _, _, addr = info
            ip = addr[0]
            if ip in seen or ip.startswith("fe80"):
                continue
            seen.add(ip)
            fam_s = "IPv4" if fam == socket.AF_INET else "IPv6"
            lines.append(f"  {fam_s}: {ip}")
    except socket.gaierror:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        lines.append(f"Основной IP (маршрут наружу): {s.getsockname()[0]}")
        s.close()
    except OSError:
        pass
    return text_result("\n".join(lines))


def tool_net_quality(args):
    host = args.get("host", "1.1.1.1").strip()
    count = int(args.get("count", 10))
    count = max(4, min(count, 50))
    flag = "-n" if IS_WINDOWS else "-c"
    out, _, _ = run_hidden(["ping", flag, str(count), host], timeout=count * 2 + 20)
    times = []
    for line in out.splitlines():
        low = line.lower()
        if ("ответ от" not in low) and ("reply from" not in low):
            continue
        if re.search(r"<\s*1\s*(?:ms|мс)", low):
            times.append(0.5)
            continue
        m = re.search(r"=\s*(\d+(?:[.,]\d+)?)\s*(?:ms|мс)", line, re.IGNORECASE)
        if m:
            times.append(float(m.group(1).replace(",", ".")))
    lost = count - len(times)
    if not times:
        return text_result(f"{host}: все {count} пакетов потеряны — хост недоступен")
    jitter = 0.0
    if len(times) > 1:
        jitter = sum(abs(times[i] - times[i - 1]) for i in range(1, len(times))) / (len(times) - 1)
    lines = [f"Качество канала до {host} ({count} пакетов):",
             f"  Потери: {lost}/{count} ({lost / count * 100:.0f}%)",
             f"  Задержка: мин {min(times):.0f} / ср {sum(times) / len(times):.0f} / макс {max(times):.0f} мс",
             f"  Джиттер: {jitter:.0f} мс",
             "  Оценка: " + ("отлично для игр/звонков" if lost == 0 and jitter < 5
                             else "нормально для работы" if lost / count < 0.05 and jitter < 30
                             else "плохо — возможны лаги")]
    return text_result("\n".join(lines))


def tool_banner_grab(args):
    host = args.get("host", "").strip()
    port = int(args.get("port", 0))
    if not host or not port:
        return err_result("Нужны host и port")
    timeout = float(args.get("timeout", 5))
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if port in (80, 8080):
                s.sendall(b"HEAD / HTTP/1.0\r\nHost: x\r\n\r\n")
            try:
                banner = s.recv(512).decode("utf-8", "replace").strip()
            except socket.timeout:
                banner = ""
    except OSError as e:
        return text_result(f"{host}:{port} — не удалось прочитать баннер ({e})")
    if not banner:
        return text_result(f"{host}:{port} — сервис не прислал баннер (пассивный)")
    return text_result(f"{host}:{port} баннер:\n{banner[:400]}")


def tool_whois(args):
    query = args.get("query", "").strip()
    if not query:
        return err_result("Укажите query (домен или IP)")

    def ask(server, q, timeout=10):
        s = socket.create_connection((server, 43), timeout=timeout)
        s.sendall((q + "\r\n").encode())
        data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
            if len(data) > 20000:
                break
        s.close()
        return data.decode("utf-8", "replace")

    try:
        first = ask("whois.iana.org", query)
        refer = ""
        for line in first.splitlines():
            if line.lower().startswith("refer:"):
                refer = line.split(":", 1)[1].strip()
                break
        if refer:
            detailed = ask(refer, query)
        else:
            detailed = first
    except OSError as e:
        return err_result(f"WHOIS не удался: {e}")
    keep = []
    keys = ("domain name", "registrar", "creation", "updated", "expir", "name server",
            "orgname", "netname", "country", "descr", "status", "sponsoring")
    for line in detailed.splitlines():
        low = line.lower()
        if any(low.startswith(k) for k in keys) and ":" in line:
            keep.append(line.strip())
    out = "\n".join(dict.fromkeys(keep))[:3000]
    return text_result(f"WHOIS {query}:\n{out if out else detailed[:2000]}")


def tool_wifi_scan(args=None):
    system = platform.system()
    if IS_WINDOWS:
        out, err, code = run_hidden(["netsh", "wlan", "show", "networks", "mode=bssid"], timeout=20)
        if code != 0 or not out.strip():
            return err_result("Wi-Fi адаптер не найден или выключен")
        return text_result(out.strip()[:6000])
    if system == "Darwin":
        try:
            out, err, code = run_hidden(
                ["/System/Library/PrivateFrameworks/Apple80211.framework/"
                 "Versions/Current/Resources/airport", "-s"], timeout=30)
        except FileNotFoundError:
            out, code = "", -1
        if code == 0 and out.strip():
            return text_result("Wi-Fi сети поблизости (macOS, airport -s):\n"
                               + out.strip()[:6000])
        try:
            out2, err2, code2 = run_hidden(["wdutil", "info"], timeout=30)
        except FileNotFoundError:
            out2, code2 = "", -1
        if code2 == 0 and out2.strip():
            return text_result(
                "Утилита airport удалена из этой версии macOS; показан вывод "
                "'wdutil info' — только ТЕКУЩАЯ сеть (полный скан требует sudo):\n"
                + out2.strip()[:6000])
        return err_result(
            "Не удалось выполнить Wi-Fi scan на macOS: утилита airport удалена "
            "начиная с macOS 15, а 'wdutil info' недоступен или требует sudo "
            "для полного сканирования. На macOS без sudo видна только текущая сеть.")
    return err_result("Wi-Fi scan поддерживается только на Windows и macOS")


def tool_wifi_passwords(args=None):
    require_windows()
    out, err, code = run_hidden(["netsh", "wlan", "show", "profiles"], timeout=20)
    if code != 0:
        return err_result("Wi-Fi профили недоступны (нет адаптера?): " + err.strip()[:200])
    profiles = []
    for line in out.splitlines():
        if ":" in line and ("профиль" in line.lower() or "profile" in line.lower()):
            name = line.split(":", 1)[1].strip()
            if name:
                profiles.append(name)
    if not profiles:
        return text_result("Сохранённых Wi-Fi профилей нет")
    lines = [f"Сохранённые Wi-Fi сети ({len(profiles)}):"]
    for name in profiles:
        out2, _, _ = run_hidden(["netsh", "wlan", "show", "profile", f"name={name}", "key=clear"], timeout=15)
        pwd = "—"
        auth = ""
        for l2 in out2.splitlines():
            ll = l2.strip().lower()
            if ("key content" in ll) or ("содержимое ключа" in ll):
                pwd = l2.split(":", 1)[1].strip() if ":" in l2 else "—"
            if ll.startswith(("authentication", "проверка подлинности")) and ":" in l2:
                auth = l2.split(":", 1)[1].strip()
        lines.append(f"  {name} [{auth}]: {pwd}")
    return text_result("\n".join(lines))


def tool_network_info(args=None):
    require_windows()
    out, _, _ = run_hidden(["ipconfig", "/all"])
    return text_result(out.strip()[:8000])


def tool_open_ports(args=None):
    cmd = ["netstat", "-ano"] if IS_WINDOWS else ["ss", "-tlnp"]
    out, err, code = run_hidden(cmd, timeout=30)
    if code != 0:
        return err_result("Не удалось получить список портов: " + err.strip()[:200])
    lines = [l for l in out.splitlines() if "LISTEN" in l.upper()]
    header = "Listening TCP-порты (адрес:порт + PID):" if IS_WINDOWS else "Listening TCP-порты:"
    return text_result(header + "\n" + "\n".join(lines[:80]))


def tool_set_dns(args):
    require_windows()
    adapter = args.get("adapter", "").strip()
    primary = args.get("primary", "").strip()
    secondary = args.get("secondary", "").strip()
    if not adapter or not primary:
        return err_result("Нужны adapter и primary")
    out, err, code = run_hidden(["netsh", "interface", "ip", "set", "dnsservers",
                                 f"name={adapter}", "static", primary, "primary"], timeout=20)
    if code != 0:
        return err_result("Не удалось (нужны права администратора?): " + (err.strip() or out.strip())[:300])
    result = f"DNS {primary} установлен на адаптере «{adapter}»"
    if secondary:
        run_hidden(["netsh", "interface", "ip", "add", "dnsservers",
                    f"name={adapter}", secondary, "index=2"], timeout=20)
        result += f", запасной {secondary}"
    run_hidden(["ipconfig", "/flushdns"])
    return text_result(result + "\nDNS-кеш сброшен")


def tool_flush_dns(args=None):
    if IS_WINDOWS:
        out, _, _ = run_hidden(["ipconfig", "/flushdns"])
    else:
        out, _, _ = run_hidden(["resolvectl", "flush-caches"])
    return text_result("DNS-кеш сброшен\n" + out.strip()[:300])


def _is_loopback_endpoint(addr):
    host = addr.rsplit(":", 1)[0].strip("[]")
    return host.startswith("127.") or host == "::1"


def tool_active_connections(args):
    limit = max(1, min(int(args.get("limit", 30)), 500))
    include_loopback = bool(args.get("include_loopback", False))
    conns = []  # list of (local, remote, pid, proc_name)

    if IS_WINDOWS:
        out, err, code = run_hidden(["netstat", "-ano"], timeout=30)
        if code != 0 and not out.strip():
            return err_result("netstat failed: " + err.strip()[:200])
        pid_names = {}
        try:
            tl, _, tl_code = run_hidden(["tasklist", "/fo", "csv", "/nh"], timeout=30)
            if tl_code == 0:
                for line in tl.splitlines():
                    parts = [p.strip('"') for p in line.split('","')]
                    if len(parts) >= 2 and parts[1].isdigit():
                        pid_names[parts[1]] = parts[0]
        except Exception:
            pass
        for line in out.splitlines():
            m = re.match(r"\s*TCP\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s*$", line, re.IGNORECASE)
            if m and m.group(3).upper() in ("ESTABLISHED", "УСТАНОВЛЕНО"):
                pid = m.group(4)
                conns.append((m.group(1), m.group(2), pid,
                              pid_names.get(pid, "pid " + pid)))
    elif platform.system() == "Darwin":
        parsed = False
        try:
            out, err, code = run_hidden(["lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED"], timeout=30)
            for line in out.splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 9 and "->" in parts[-1]:
                    local, _, remote = parts[-1].rpartition("->")
                    conns.append((local, remote, parts[1], parts[0]))
                    parsed = True
        except Exception:
            pass
        if not parsed:
            out, err, code = run_hidden(["netstat", "-anv", "-p", "tcp"], timeout=30)
            for line in out.splitlines():
                m = re.match(r"\s*tcp\d*\s+\d+\s+\d+\s+(\S+)\s+(\S+)\s+ESTABLISHED", line)
                if m:
                    # macOS netstat writes port as the last dot-separated octet
                    def split_hp(ep):
                        h, _, p = ep.rpartition(".")
                        return f"{h}:{p}"
                    conns.append((split_hp(m.group(1)), split_hp(m.group(2)), "", "?"))
    else:
        out, err, code = run_hidden(["ss", "-tnp", "state", "established"], timeout=30)
        if code == 0 and out.strip():
            for line in out.splitlines():
                m = re.match(r"\s*ESTAB\s+\d+\s+\d+\s+(\S+)\s+(\S+)(.*)$", line)
                if not m:
                    continue
                proc = ""
                pid = ""
                pm = re.search(r'\(\("([^"]+)",pid=(\d+)', m.group(3))
                if pm:
                    proc, pid = pm.group(1), pm.group(2)
                conns.append((m.group(1), m.group(2), pid, proc or ("pid " + pid if pid else "?")))
        else:
            out, err, code = run_hidden(["netstat", "-tnp"], timeout=30)
            if code != 0 and not out.strip():
                return err_result("Neither 'ss' nor 'netstat' is available: " + err.strip()[:200])
            for line in out.splitlines():
                m = re.match(r"\s*tcp\d*\s+\d+\s+\d+\s+(\S+)\s+(\S+)\s+ESTABLISHED\s+(\S+)", line)
                if m:
                    proc_pid = m.group(3)
                    pid, _, proc = proc_pid.partition("/")
                    conns.append((m.group(1), m.group(2), pid if pid.isdigit() else "",
                                  proc or "?"))

    if not include_loopback:
        conns = [c for c in conns if not (_is_loopback_endpoint(c[0]) and _is_loopback_endpoint(c[1]))]
    if not conns:
        return text_result("No established TCP connections found"
                           + ("" if include_loopback else " (loopback hidden)"))

    groups = {}
    for local, remote, pid, proc in conns:
        key = f"{proc}" + (f" (pid {pid})" if pid else "")
        groups.setdefault(key, []).append((local, remote))
    total = len(conns)
    shown = 0
    lines = [f"Active TCP connections (ESTABLISHED): {total}"
             + ("" if include_loopback else ", loopback hidden"),
             "Grouped by process:"]
    for key in sorted(groups, key=lambda k: -len(groups[k])):
        if shown >= limit:
            break
        lines.append(f"  {key} - {len(groups[key])} connection(s):")
        for local, remote in groups[key]:
            if shown >= limit:
                break
            lines.append(f"    {local}  ->  {remote}")
            shown += 1
    if total > shown:
        lines.append(f"  ... and {total - shown} more (raise 'limit' to see them)")
    return text_result("\n".join(lines))


def tool_route_table(args=None):
    system = platform.system()
    if IS_WINDOWS:
        out, err, code = run_hidden(["route", "print", "-4"], timeout=30)
        if code != 0 and not out.strip():
            return err_result("'route print' failed: " + err.strip()[:200])
        routes = []
        in_routes = False
        for line in out.splitlines():
            if re.search(r"active routes|активные маршруты", line, re.IGNORECASE):
                in_routes = True
                continue
            if in_routes:
                if re.search(r"persistent routes|постоянные маршруты", line, re.IGNORECASE):
                    break
                m = re.match(r"\s*(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+)\s*$", line)
                if m:
                    routes.append(m.groups())
        if not routes:
            return text_result("Could not parse the routing table. Raw output:\n" + out.strip()[:4000])
        lines = [f"IPv4 routing table: {len(routes)} active routes (* = default route)",
                 f"  {'DESTINATION':<15} {'MASK':<15} {'GATEWAY':<18} {'INTERFACE':<15} METRIC"]
        for dest, mask, gw, iface, metric in routes:
            default = dest == "0.0.0.0" and mask == "0.0.0.0"
            mark = "*" if default else " "
            lines.append(f"{mark} {dest:<15} {mask:<15} {gw:<18} {iface:<15} {metric}"
                         + ("  <- DEFAULT ROUTE" if default else ""))
        return text_result("\n".join(lines))
    elif system == "Darwin":
        out, err, code = run_hidden(["netstat", "-rn", "-f", "inet"], timeout=30)
        if code != 0 and not out.strip():
            return err_result("'netstat -rn' failed: " + err.strip()[:200])
        lines = ["IPv4 routing table (netstat -rn -f inet):"]
        for line in out.splitlines():
            if not line.strip():
                continue
            lines.append(("* " if line.split()[0] == "default" else "  ") + line)
        return text_result("\n".join(lines)[:5000])
    else:
        try:
            out, err, code = run_hidden(["ip", "route"], timeout=30)
        except FileNotFoundError:
            return err_result("The 'ip' command is not available on this system")
        if code != 0 and not out.strip():
            return err_result("'ip route' failed: " + err.strip()[:200])
        lines = ["IPv4 routing table (ip route):"]
        for line in out.splitlines():
            if not line.strip():
                continue
            lines.append(("* " if line.startswith("default") else "  ") + line)
        return text_result("\n".join(lines))


def tool_firewall_status(args=None):
    system = platform.system()
    if IS_WINDOWS:
        out, err, code = run_hidden(["netsh", "advfirewall", "show", "allprofiles"], timeout=30)
        if code != 0 and not out.strip():
            return err_result("netsh advfirewall failed (admin rights may be required): "
                              + (err.strip() or out.strip())[:200])
        profiles = []
        name = None
        for line in out.splitlines():
            m = re.match(r"\s*(.+?)\s+(?:profile\s+)?settings\s*:", line, re.IGNORECASE) or \
                re.match(r"\s*параметры\s+(.+?)\s*:?\s*$", line, re.IGNORECASE)
            if m:
                name = m.group(1).strip()
                continue
            if name and re.match(r"\s*(state|состояние)\s+", line, re.IGNORECASE):
                val = line.split()[-1].upper()
                on = val.startswith("ВКЛ") or "ON" in val
                profiles.append((name, "ON" if on else "OFF"))
                name = None
        if not profiles:
            return text_result("Could not parse netsh output. Raw output:\n" + out.strip()[:3000])
        lines = ["Windows Firewall status (netsh advfirewall):"]
        for pname, state in profiles:
            lines.append(f"  {pname:<20} {state}")
        enabled = sum(1 for _, s in profiles if s == "ON")
        lines.append(f"Summary: {enabled}/{len(profiles)} profiles enabled")
        return text_result("\n".join(lines))
    elif system == "Darwin":
        try:
            out, err, code = run_hidden(
                ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"], timeout=20)
        except FileNotFoundError:
            return err_result("socketfilterfw not found (ApplicationFirewall is unavailable)")
        body = (out + "\n" + err).strip()
        if not body:
            return err_result("socketfilterfw returned no output (check permissions)")
        return text_result("macOS Application Firewall:\n" + body)
    else:
        try:
            out, err, code = run_hidden(["ufw", "status"], timeout=20)
            if code == 0 and out.strip():
                return text_result("Linux firewall (ufw status):\n" + out.strip()[:3000])
        except FileNotFoundError:
            pass
        try:
            out, err, code = run_hidden(["iptables", "-L", "-n"], timeout=20)
        except FileNotFoundError:
            return err_result("Neither 'ufw' nor 'iptables' is available on this system")
        if code != 0:
            return err_result("iptables failed (root rights may be required): " + err.strip()[:200])
        lines = ["Linux firewall (iptables -L -n, first chains):"]
        count = 0
        for line in out.splitlines():
            if line.startswith("Chain") or count < 40:
                lines.append(line)
                count += 1
            else:
                break
        return text_result("\n".join(lines))


# --------------------------------------------------------------------------- #
#  OUI table: first 3 bytes of a MAC -> vendor (compact list of common ones)
# --------------------------------------------------------------------------- #
_OUI_VENDORS = {
    "3C22FB": "Apple", "A4B197": "Apple", "F01898": "Apple", "8C8590": "Apple",
    "ACDE48": "Apple",
    "8CF5A3": "Samsung", "342387": "Samsung", "E8508B": "Samsung",
    "001B21": "Intel", "3C970E": "Intel", "A4C3F0": "Intel", "8C8D28": "Intel",
    "640980": "Xiaomi", "F8A45F": "Xiaomi", "3480B3": "Xiaomi",
    "00E0FC": "Huawei", "48DB50": "Huawei", "AC853D": "Huawei",
    "50C7BF": "TP-Link", "30DE4B": "TP-Link", "C025E9": "TP-Link",
    "001B54": "Cisco", "002304": "Cisco",
    "B827EB": "Raspberry Pi", "DCA632": "Raspberry Pi", "E45F01": "Raspberry Pi",
    "00E04C": "Realtek",
    "049226": "ASUS", "AC220B": "ASUS",
    "00155D": "Microsoft (Hyper-V)", "281878": "Microsoft",
    "F4F5D8": "Google", "546009": "Google",
    "246F28": "Espressif", "30AEA4": "Espressif",
    "44650D": "Amazon",
}


def _oui_vendor(mac):
    """Return the vendor for a MAC's OUI prefix, or '' when unknown."""
    prefix = mac.upper().replace("-", "").replace(":", "")[:6]
    return _OUI_VENDORS.get(prefix, "")


def tool_arp_table(args=None):
    entries = []  # list of (ip, mac, type)

    def add(ip, mac, entry_type):
        try:
            if int(ip.split(".")[0]) >= 224:  # multicast/broadcast noise
                return
        except (ValueError, IndexError):
            return
        mac = mac.lower().replace("-", ":")
        if mac == "ff:ff:ff:ff:ff:ff":
            return
        if entry_type.lower().startswith(("dyn", "дин")):
            entry_type = "dynamic"
        elif entry_type.lower().startswith(("sta", "ста")):
            entry_type = "static"
        entries.append((ip, mac, entry_type))

    if IS_WINDOWS:
        out, err, code = run_hidden(["arp", "-a"], timeout=15)
        for line in out.splitlines():
            m = re.match(r"\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\S+)", line)
            if m:
                add(m.group(1), m.group(2), m.group(3))
    elif platform.system() == "Darwin":
        out, err, code = run_hidden(["arp", "-a"], timeout=15)
        for line in out.splitlines():
            m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})", line)
            if m:
                add(m.group(1), m.group(2), "dynamic")
    else:
        out, err, code = run_hidden(["ip", "neigh"], timeout=15)
        if code != 0 or not out.strip():
            # fall back to arp -a (busybox / minimal systems)
            out, err, code = run_hidden(["arp", "-a"], timeout=15)
            for line in out.splitlines():
                m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})", line)
                if m:
                    add(m.group(1), m.group(2), "dynamic")
        else:
            for line in out.splitlines():
                m = re.match(r"(\d+\.\d+\.\d+\.\d+)\s+dev\s+\S+\s+lladdr\s+([0-9a-fA-F:]{17})\s*(\S*)", line)
                if m:
                    state = m.group(3).upper()
                    add(m.group(1), m.group(2), "static" if state == "PERMANENT" else "dynamic")

    if not entries:
        return text_result("ARP cache is empty (or the system arp command is unavailable)")
    entries.sort(key=lambda e: [int(x) for x in e[0].split(".")])
    lines = [f"Local ARP cache: {len(entries)} entries",
             f"  {'IP':<15} {'MAC':<17} {'VENDOR':<20} TYPE"]
    for ip, mac, entry_type in entries:
        vendor = _oui_vendor(mac) or "?"
        lines.append(f"  {ip:<15} {mac:<17} {vendor:<20} {entry_type}")
    return text_result("\n".join(lines))


_DNS_PROPAGATION_RESOLVERS = [
    ("Cloudflare", "1.1.1.1"), ("Cloudflare alt", "1.0.0.1"),
    ("Google", "8.8.8.8"), ("Google alt", "8.8.4.4"),
    ("Quad9", "9.9.9.9"), ("Quad9 ECS", "9.9.9.11"),
    ("OpenDNS", "208.67.222.222"), ("Yandex", "77.88.8.8"),
]


def tool_dns_propagation(args):
    domain = args.get("domain", "").strip()
    if not domain:
        return err_result("'domain' is required, e.g. example.com")
    qtype = (args.get("record_type") or "A").upper()
    allowed = ("A", "AAAA", "MX", "TXT", "NS", "CNAME")
    if qtype not in allowed:
        return err_result(f"record_type {qtype} is not supported ({', '.join(allowed)})")

    def probe(name, server):
        t0 = time.time()
        try:
            answers = _dns_query(domain, qtype, server=server, timeout=5)
            return name, server, sorted(a.lower() for a in answers), (time.time() - t0) * 1000, None
        except Exception as e:
            return name, server, None, (time.time() - t0) * 1000, str(e)[:80]

    with ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(lambda p: probe(*p), _DNS_PROPAGATION_RESOLVERS))

    ok = [r for r in results if r[2] is not None]
    distinct = {tuple(r[2]) for r in ok}
    if len(ok) >= 2:
        consistent = len(distinct) <= 1
    else:
        consistent = None  # not enough data to compare

    lines = [f"{domain} ({qtype}) across {len(results)} public resolvers:"]
    for name, server, answers, dt, error in results:
        if answers is not None:
            body = ", ".join(answers) if answers else "(no records)"
            lines.append(f"  {name:<15} ({server:<15}) {dt:>5.0f} ms  {body}")
        else:
            lines.append(f"  {name:<15} ({server:<15})    ---  {error}")
    if consistent is True:
        lines.append(f"Consistent: YES - all {len(ok)} responding resolvers agree")
    elif consistent is False:
        lines.append(f"Consistent: NO - {len(distinct)} different answer sets "
                     f"(propagation still in progress, or geo-DNS/round-robin)")
    else:
        lines.append("Consistent: UNKNOWN - fewer than 2 resolvers answered")
    return text_result("\n".join(lines))


def tool_http_benchmark(args):
    url = args.get("url", "").strip()
    if not url:
        return err_result("'url' is required, e.g. https://api.example.com/health")
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    method = (args.get("method") or "HEAD").upper()
    if method not in ("HEAD", "GET"):
        return err_result("method must be HEAD or GET")
    count = max(1, min(int(args.get("requests", 10)), 50))
    timeout = float(args.get("timeout", 10))

    latencies = []
    statuses = {}
    failures = 0
    for _ in range(count):
        req = urllib.request.Request(url, headers={"User-Agent": "net-admin-mcp"}, method=method)
        t0 = time.time()
        status = None
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                status = r.status
                if method == "GET":
                    r.read()  # consume the body for a fair measurement
        except urllib.error.HTTPError as e:
            status = e.code  # a real HTTP response, just not 2xx
        except Exception:
            pass  # timeout / DNS / TLS failure
        dt = (time.time() - t0) * 1000
        if status is None:
            failures += 1
        else:
            latencies.append(dt)
            statuses[status] = statuses.get(status, 0) + 1

    if not latencies:
        return text_result(f"{method} {url}: all {count} requests failed (network/DNS/TLS error)")
    latencies.sort()
    n = len(latencies)

    def pct(p):
        idx = math.ceil(p / 100 * n) - 1
        return latencies[max(0, min(idx, n - 1))]

    mean = sum(latencies) / n
    success = sum(v for k, v in statuses.items() if k < 400)
    dist = ", ".join(f"{code}x{num}" for code, num in sorted(statuses.items())) or "-"
    lines = [f"HTTP benchmark: {method} {url} x{count}",
             f"  Success rate: {success}/{count} ({success / count * 100:.0f}%)"
             + (f", {failures} network failures" if failures else ""),
             f"  Latency ms: min {latencies[0]:.0f} / p50 {pct(50):.0f} / p95 {pct(95):.0f}"
             f" / max {latencies[-1]:.0f} / mean {mean:.0f}",
             f"  Status codes: {dist}"]
    return text_result("\n".join(lines))


def tool_port_watch(args):
    host = args.get("host", "").strip()
    port = int(args.get("port", 0) or 0)
    if not host or not port:
        return err_result("Нужны host и port")
    interval = max(1, min(float(args.get("interval", 2)), 30))
    budget = max(5, min(float(args.get("timeout", 30)), 300))
    deadline = time.monotonic() + budget
    probe_timeout = min(interval, 5)

    def probe():
        try:
            with socket.create_connection((host, port), timeout=probe_timeout):
                return True
        except OSError:
            return False

    state = probe()
    t0 = time.monotonic()
    lines = [f"Наблюдение за {host}:{port} (интервал {interval:.0f} с, лимит {budget:.0f} с)",
             f"  [{time.strftime('%H:%M:%S')}] начальное состояние: "
             + ("ОТКРЫТ" if state else "ЗАКРЫТ")]
    transitions = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(interval, remaining))
        new_state = probe()
        if new_state != state:
            transitions += 1
            lines.append(f"  [{time.strftime('%H:%M:%S')}] переход: "
                         + ("ЗАКРЫТ -> ОТКРЫТ" if new_state else "ОТКРЫТ -> ЗАКРЫТ"))
            state = new_state
    duration = time.monotonic() - t0
    if transitions:
        lines.append(f"Итог: {transitions} переходов, конечное состояние: "
                     + ("ОТКРЫТ" if state else "ЗАКРЫТ"))
    else:
        lines.append("Итог: состояние не менялось, конечное состояние: "
                     + ("ОТКРЫТ" if state else "ЗАКРЫТ"))
    lines.append(f"Наблюдение длилось {duration:.1f} с")
    return text_result("\n".join(lines))


# --------------------------------------------------------------------------- #
#  mDNS (RFC 6762) - minimal stdlib implementation
# --------------------------------------------------------------------------- #
_MDNS_ADDR = ("224.0.0.251", 5353)


def _mdns_encode_name(name):
    """Wire-format a domain name as length-prefixed labels."""
    return b"".join(bytes([len(p)]) + p.encode("ascii", "replace")
                    for p in name.strip(".").split(".") if p) + b"\x00"


def _mdns_decode_name(data, off):
    """Decode a (possibly compressed) domain name. Returns (name, end_offset)."""
    labels = []
    jumped = False
    end = off
    for _ in range(64):  # pointer-loop guard
        if off >= len(data):
            break
        ln = data[off]
        if ln == 0:
            if not jumped:
                end = off + 1
            break
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(data):
                break
            ptr = struct.unpack(">H", data[off:off + 2])[0] & 0x3FFF
            if not jumped:
                end = off + 2
            off = ptr
            jumped = True
            continue
        labels.append(data[off + 1:off + 1 + ln].decode("utf-8", "replace"))
        off += 1 + ln
        if not jumped:
            end = off
    return ".".join(labels), end


def _mdns_parse(data):
    """Parse a DNS message; return dict with ptrs/srvs/addrs lists."""
    found = {"ptrs": [], "srvs": [], "addrs": {}}
    if len(data) < 12:
        return found
    qd, an, ns, ar = struct.unpack(">4H", data[4:12])
    off = 12
    try:
        for _ in range(qd):
            _, off = _mdns_decode_name(data, off)
            off += 4
        for _ in range(an + ns + ar):
            name, off = _mdns_decode_name(data, off)
            if off + 10 > len(data):
                break
            rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[off:off + 10])
            rdata_off = off + 10
            off = rdata_off + rdlen
            if off > len(data):
                break
            if rtype == 12:  # PTR
                target, _ = _mdns_decode_name(data, rdata_off)
                if target:
                    found["ptrs"].append((name, target))
            elif rtype == 33 and rdlen >= 7:  # SRV
                port = struct.unpack(">H", data[rdata_off + 4:rdata_off + 6])[0]
                target, _ = _mdns_decode_name(data, rdata_off + 6)
                if target:
                    found["srvs"].append((name, target, port))
            elif rtype == 1 and rdlen == 4:  # A
                found["addrs"][name] = socket.inet_ntoa(data[rdata_off:rdata_off + 4])
            elif rtype == 28 and rdlen == 16:  # AAAA
                found["addrs"].setdefault(name, socket.inet_ntop(
                    socket.AF_INET6, data[rdata_off:rdata_off + 16]))
    except (IndexError, struct.error):
        pass
    return found


def tool_mdns_discover(args):
    timeout = max(2, min(int(args.get("timeout", 5)), 30))
    service = (args.get("service") or "_services._dns-sd._udp.local").strip()
    if not service:
        service = "_services._dns-sd._udp.local"

    header = struct.pack(">6H", 0, 0, 1, 0, 0, 0)
    question = _mdns_encode_name(service) + struct.pack(">HH", 12, 1)  # PTR, IN
    packet = header + question

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    except OSError:
        pass
    try:
        sock.bind(("", 5353))
    except OSError:
        pass  # cannot join 5353 - keep receiving on the ephemeral port
    sock.settimeout(0.5)

    ptrs, srvs, addrs = [], [], {}
    deadline = time.monotonic() + timeout
    try:
        try:
            sock.sendto(packet, _MDNS_ADDR)
        except OSError:
            pass
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sock.settimeout(min(0.5, remaining))
            try:
                data, _ = sock.recvfrom(65535)
            except socket.timeout:
                continue
            parsed = _mdns_parse(data)
            ptrs.extend(parsed["ptrs"])
            srvs.extend(parsed["srvs"])
            addrs.update(parsed["addrs"])
    finally:
        sock.close()

    # group service instances by service type
    groups = {}
    for qname, target in ptrs:
        if qname.endswith(".local"):
            groups.setdefault(qname, set()).add(target)
    srv_map = {}
    for name, host, port in srvs:
        srv_map[name] = (host, port)

    if not groups and not srv_map and not addrs:
        return text_result(
            f"mDNS: за {timeout} с никто не ответил на запрос «{service}» "
            "(224.0.0.251:5353). Возможно, multicast фильтруется в этой сети "
            "или поблизости нет mDNS-устройств.")

    lines = [f"mDNS discovery: «{service}» ({timeout} с)"]
    if groups:
        lines.append("Найденные сервисы:")
        for stype in sorted(groups):
            lines.append(f"  {stype}:")
            for inst in sorted(groups[stype]):
                extra = ""
                if inst in srv_map:
                    host, port = srv_map[inst]
                    ip = addrs.get(host, "")
                    extra = f"  ->  {host}:{port}" + (f" ({ip})" if ip else "")
                lines.append(f"    {inst}{extra}")
    loose = {n: hp for n, hp in srv_map.items()
             if not any(n in s for s in groups.values())}
    if loose:
        lines.append("SRV-записи:")
        for name, (host, port) in sorted(loose.items()):
            ip = addrs.get(host, "")
            lines.append(f"  {name} -> {host}:{port}" + (f" ({ip})" if ip else ""))
    if addrs:
        lines.append("Адреса хостов:")
        for name, ip in sorted(addrs.items()):
            lines.append(f"  {name} -> {ip}")
    return text_result("\n".join(lines))


_SEC_HEADERS = [
    ("strict-transport-security", "HSTS: принудительный HTTPS"),
    ("content-security-policy", "CSP: ограничение источников контента"),
    ("x-frame-options", "защита от clickjacking (или frame-ancestors в CSP)"),
    ("x-content-type-options", "nosniff: защита от MIME-сниффинга"),
    ("referrer-policy", "контроль утечки Referer"),
    ("permissions-policy", "ограничение браузерных API"),
]


def tool_http_security_headers(args):
    url = args.get("url", "").strip()
    if not url:
        return err_result("Укажите url")
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    req = urllib.request.Request(
        url, headers={"User-Agent": "net-admin-mcp"}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            headers = {k.lower(): v for k, v in r.headers.items()}
            final_url = r.geturl()
            status = r.status
    except Exception as e:
        return err_result(f"Запрос не удался: {e}")
    csp = headers.get("content-security-policy", "")
    lines = [f"{final_url} (HTTP {status})", ""]
    present = 0
    for key, label in _SEC_HEADERS:
        if key in headers:
            present += 1
            val = headers[key]
            if len(val) > 70:
                val = val[:67] + "..."
            lines.append(f"  [+] {key}: {val}")
        elif key == "x-frame-options" and "frame-ancestors" in csp.lower():
            present += 1
            lines.append("  [+] x-frame-options: заменён frame-ancestors в CSP")
        else:
            lines.append(f"  [-] {key} - отсутствует ({label})")
    grade = {6: "A", 5: "B", 4: "C", 3: "D"}.get(present, "F")
    lines.append("")
    lines.append(f"Оценка: {grade} ({present}/6 заголовков)")
    return text_result("\n".join(lines))


def tool_email_dns_health(args):
    domain = args.get("domain", "").strip()
    if not domain:
        return err_result("Укажите domain")
    server = (args.get("server") or "8.8.8.8").strip()
    lines = [f"{domain} (через {server}):"]

    def query(name, qtype):
        try:
            return _dns_query(name, qtype, server=server), None
        except RuntimeError as e:
            if "RCODE=3" in str(e):  # NXDOMAIN = записей просто нет
                return [], None
            return None, e
        except Exception as e:
            return None, e

    mx, mx_err = query(domain, "MX")
    if mx_err:
        lines.append(f"MX: ошибка запроса ({mx_err})")
    elif mx:
        lines.append(f"MX ({len(mx)}):")
        lines += ["  " + m for m in mx]
    else:
        lines.append("MX: записей нет - домен не принимает почту")

    txts, txt_err = query(domain, "TXT")
    if txt_err:
        lines.append(f"SPF: ошибка запроса ({txt_err})")
    else:
        spfs = [t for t in txts if t.lower().startswith("v=spf1")]
        if len(spfs) > 1:
            lines.append("SPF: ОШИБКА - несколько SPF-записей "
                         "(по стандарту должна быть одна)")
            lines.append("  " + spfs[0][:120])
        elif spfs:
            lines.append("SPF: " + spfs[0][:120])
        else:
            lines.append("SPF: не найден (v=spf1) - спуфинг писем "
                         "никак не ограничен")

    dtxts, dm_err = query("_dmarc." + domain, "TXT")
    if dm_err:
        lines.append(f"DMARC: ошибка запроса ({dm_err})")
    else:
        dm = [t for t in dtxts if t.lower().startswith("v=dmarc1")]
        if dm:
            lines.append("DMARC: " + dm[0][:120])
        else:
            lines.append(f"DMARC: не найден (_dmarc.{domain}) - "
                         f"политика обработки подделок не задана")
    return text_result("\n".join(lines))


# --------------------------------------------------------------------------- #
#  tools schema
# --------------------------------------------------------------------------- #
TOOLS = [
    {"name": "ping_host", "description": "Ping a host (IP or domain) using the system ping command and return per-reply latency plus min/avg/max statistics and packet loss. Use for one-off connectivity checks; for comparing DNS providers use dns_test, for a deeper quality report (jitter) use net_quality. 'count' sets packets sent (default 4).",
     "inputSchema": {"type": "object", "properties": {
         "host": {"type": "string", "description": "IP or domain, e.g. 8.8.8.8 or google.com"},
         "count": {"type": "number", "description": "number of echo requests (default 4, max 20)"}},
         "required": ["host"]}},
    {"name": "port_check", "description": "Check whether a single TCP port on a remote or local host is open by attempting a socket connection. Reports open/closed/timeout with connect latency in ms. Example: host='192.168.1.1', port=445. For scanning many ports at once use port_scan; for listening ports on THIS machine use open_ports.",
     "inputSchema": {"type": "object", "properties": {
         "host": {"type": "string", "description": "IP or hostname to connect to"},
         "port": {"type": "number", "description": "TCP port number, e.g. 3389"},
         "timeout": {"type": "number", "description": "seconds to wait (default 5)"}},
         "required": ["host", "port"]}},
    {"name": "port_scan", "description": "Scan a range of TCP ports on a host with 200 parallel threads and return the list of open ones (max 5000 ports per call, 120s deadline). Use for a broad port audit of one host; for a single known port use port_check (faster, gives latency). Output: comma-separated open port numbers or a not-found message.",
     "inputSchema": {"type": "object", "properties": {
         "host": {"type": "string", "description": "IP or hostname to scan"},
         "start": {"type": "number", "description": "first port (default 1)"},
         "end": {"type": "number", "description": "last port (default 1024, max start+5000)"},
         "timeout": {"type": "number", "description": "per-port connect timeout in seconds (default 0.5)"}},
         "required": ["host"]}},
    {"name": "public_ip", "description": "Show this machine's public IP address, ISP/organization, approximate location and hostname (ipinfo.io with fallbacks). Use when the user asks for their own external IP; for geolocating ANOTHER IP use ip_info, for local adapter addresses use network_interfaces. Output: four labelled lines.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "speed_test", "description": "Measure real download speed by fetching a test file from Cloudflare's edge (default 25 MB, adjustable via 'mb', capped at 200 MB) and report downloaded size, elapsed time and Mbps. Use when the user complains about slow internet; for latency/loss/jitter use net_quality, for DNS speed use dns_test.",
     "inputSchema": {"type": "object", "properties": {
         "mb": {"type": "number", "description": "test file size in MB (default 25, max 200)"}}}},
    {"name": "dns_test", "description": "Measure DNS resolution latency of major public resolvers (Cloudflare 1.1.1.1, Google 8.8.8.8, Quad9, AdGuard) via parallel raw DNS queries, ranked fastest to slowest. Use when the user asks which DNS to pick; to actually apply a server on Windows use set_dns, for resolving a specific domain use dns_lookup. Output: one 'provider (IP): N ms' line per resolver; unreachable providers are marked.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "dns_lookup", "description": "Resolve DNS records of a specific type (A, AAAA, MX, TXT, NS, CNAME, SOA, PTR) for a domain by sending a raw DNS query directly to a chosen resolver (default 8.8.8.8), bypassing the OS resolver. Use to debug DNS issues, verify record propagation, or compare what different resolvers answer for the same name; for resolver speed comparison use dns_test, for IP-to-hostname lookups prefer reverse_dns. Output: one record per line (MX records include priority); NXDOMAIN, timeouts and unsupported types return clear error messages. Example: domain='example.com', type='MX', server='1.1.1.1'.",
     "inputSchema": {"type": "object", "properties": {
         "domain": {"type": "string", "description": "domain to query, e.g. example.com"},
         "type": {"type": "string", "enum": ["A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "PTR"], "description": "record type (default A)"},
         "server": {"type": "string", "description": "DNS resolver to ask (default 8.8.8.8)"}},
         "required": ["domain"]}},
    {"name": "reverse_dns", "description": "Find the PTR record (hostname) for an IP address via the system resolver. Use to identify what an IP belongs to; for provider/location details use ip_info. Returns the hostname or a not-found message.",
     "inputSchema": {"type": "object", "properties": {
         "ip": {"type": "string", "description": "IPv4/IPv6 address"}},
         "required": ["ip"]}},
    {"name": "traceroute", "description": "Trace the network path to a host hop by hop with per-hop latency (tracert/traceroute, up to max_hops). Use to find where packets slow down or die; for simple reachability use ping_host. Output mirrors the system traceroute layout, one line per hop. Can take up to a minute.",
     "inputSchema": {"type": "object", "properties": {
         "host": {"type": "string", "description": "destination IP or domain"},
         "max_hops": {"type": "number", "description": "hop limit (default 20)"}},
         "required": ["host"]}},
    {"name": "http_check", "description": "Fetch a URL and report HTTP status, response time in ms, response headers (up to 15) and final URL after redirects. Adds https:// when no scheme is given. Use to check whether a website or API endpoint is alive; 4xx/5xx responses are reported with their status, network failures return an error.",
     "inputSchema": {"type": "object", "properties": {
         "url": {"type": "string", "description": "URL to check, e.g. https://api.example.com/health"}},
         "required": ["url"]}},
    {"name": "ssl_check", "description": "Inspect the TLS certificate of host:port (default 443) over a real TLS handshake: issuer organization and CN, subject CN, expiry date with days remaining, up to 10 SAN entries, plus a warning when the cert expires within 30 days or fails chain verification. Use before certificate renewals, after deployments, or when browsers show cert errors; for general site availability use http_check instead. Output: labelled lines; unreachable hosts and handshake failures return a clear error. Example: host='github.com'.",
     "inputSchema": {"type": "object", "properties": {
         "host": {"type": "string", "description": "hostname, e.g. github.com"},
         "port": {"type": "number", "description": "TLS port (default 443)"}},
         "required": ["host"]}},
    {"name": "subnet_scan", "description": "Discover alive hosts in the local /24 subnet by parallel ping sweep (up to 64 threads) and resolve their hostnames. 'subnet' is optional - when omitted the machine's own subnet is auto-detected. Use to find devices on the LAN; for deep port analysis of a found host use port_scan. Output: count plus 'ip hostname' lines.",
     "inputSchema": {"type": "object", "properties": {
         "subnet": {"type": "string", "description": "CIDR like 192.168.1.0/24 (optional, auto-detected)"}}}},
    {"name": "wake_on_lan", "description": "Power on a sleeping or shut-down PC over the network by sending a Wake-on-LAN magic packet (6x 0xFF followed by 16x the target MAC) via UDP broadcast. Parameters: mac (required, 'aa:bb:cc:dd:ee:ff' or dash-separated), broadcast (default 255.255.255.255; use the subnet broadcast like 192.168.1.255 when targeting a specific VLAN), port (default 9). The target must have WoL enabled in BIOS and NIC settings. Use to wake a home or office machine remotely, then confirm it booted with ping_host. Returns a confirmation showing where the packet was sent.",
     "inputSchema": {"type": "object", "properties": {
         "mac": {"type": "string", "description": "target MAC, e.g. aa:bb:cc:dd:ee:ff"},
         "broadcast": {"type": "string", "description": "broadcast address (default 255.255.255.255)"},
         "port": {"type": "number", "description": "UDP port (default 9)"}},
         "required": ["mac"]}},
    {"name": "ip_info", "description": "Geolocate any IP address: ISP/organization, city/region/country, coordinates, hostname and timezone (ipinfo.io). Use to investigate a suspicious or unknown IP; for THIS machine's own address use public_ip. Private/bogon addresses yield an explanatory message.",
     "inputSchema": {"type": "object", "properties": {
         "ip": {"type": "string", "description": "IP to look up, e.g. 8.8.8.8"}},
         "required": ["ip"]}},
    {"name": "network_interfaces", "description": "List this machine's local IP addresses (IPv4/IPv6) and the primary outbound IP used for internet traffic. Cross-platform and dependency-free; on Windows use network_info for full adapter details (gateway, DNS, MAC). Output: one address per line.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "net_quality", "description": "Measure connection quality to a host: packet loss percentage, min/avg/max latency and jitter over N pings (default 10), with a plain-language verdict for gaming/calls. Use when the user complains about lag or unstable internet; for raw speed use speed_test, for a single quick check use ping_host.",
     "inputSchema": {"type": "object", "properties": {
         "host": {"type": "string", "description": "target host (default 1.1.1.1)"},
         "count": {"type": "number", "description": "number of pings (default 10, max 50)"}}}},
    {"name": "banner_grab", "description": "Connect to a TCP port and read the service banner to identify what software runs there (sends an HTTP HEAD request on ports 80/8080, passively listens otherwise). Use after port_scan to fingerprint an open port; returns a message when the service stays silent. Output: up to 400 chars of banner.",
     "inputSchema": {"type": "object", "properties": {
         "host": {"type": "string", "description": "IP or hostname"},
         "port": {"type": "number", "description": "TCP port"},
         "timeout": {"type": "number", "description": "seconds to wait (default 5)"}},
         "required": ["host", "port"]}},
    {"name": "whois", "description": "Query WHOIS for a domain or IP: registrar, creation/expiry dates, name servers, organization and country. Follows the IANA referral to the right registry automatically. Output: key fields, one per line. Use for ownership/age checks of a domain; for DNS records use dns_lookup instead.",
     "inputSchema": {"type": "object", "properties": {
         "query": {"type": "string", "description": "domain or IP, e.g. example.com"}},
         "required": ["query"]}},
    {"name": "wifi_scan", "description": "Scan nearby Wi-Fi networks and report SSID, signal strength, channel, band and authentication per BSSID. Windows: 'netsh wlan show networks mode=bssid'. macOS: the legacy 'airport -s' utility, falling back to 'wdutil info' - note that on modern macOS (15+) airport was removed and, without sudo, wdutil only exposes the CURRENT network, not a full scan. Use when the user asks which Wi-Fi networks are in range; for saved Wi-Fi passwords use wifi_passwords (Windows). Do NOT use for discovering wired LAN devices - use subnet_scan or arp_table. Returns: the raw scan output (one block per network on Windows, one line per BSSID on macOS); a clear error when there is no Wi-Fi adapter, and an explanation of macOS scanning limitations on Linux or when both macOS utilities are unavailable.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "wifi_passwords", "description": "Windows only. Recover saved Wi-Fi network passwords from Windows profiles using netsh wlan show profile with key=clear, listing every saved SSID with its authentication type and stored plaintext password. Use when the machine owner forgot their Wi-Fi password; for nearby networks in range use wifi_scan instead. Sensitive: show results only to the machine owner. Requires a Wi-Fi adapter - returns a clear error when none is present or no profiles are saved.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "network_info", "description": "Windows only. Full network configuration of every adapter: MAC, IPv4/IPv6, subnet mask, gateway, DHCP and DNS servers (ipconfig /all). Use for local adapter configuration questions; for a quick IP list on any OS use network_interfaces. Output: the full ipconfig report.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "open_ports", "description": "List listening TCP ports on THIS machine with local address and owning process PID (netstat -ano on Windows, ss -tlnp on Linux). Use to find what occupies a port or audit exposed services; for checking REMOTE hosts use port_check or port_scan. Output: up to 80 netstat/ss lines.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "active_connections", "description": "List live ESTABLISHED TCP connections of THIS machine - local address:port to remote address:port with PID and process name - grouped by process. Cross-platform: netstat -ano + tasklist on Windows, ss -tnp (netstat -tnp fallback) on Linux, lsof (netstat -anv fallback) on macOS. Answers 'what is this PC talking to right now?' and 'which process holds the connection to X?' - unlike open_ports, which shows LISTENING sockets (services waiting for clients), this shows active conversations initiated by or accepted into running processes. Loopback-to-loopback noise is hidden unless include_loopback is true. Output: per-process groups with connection lines, capped at 'limit' entries (default 30); missing system tools return a clear error instead of failing.",
     "inputSchema": {"type": "object", "properties": {
         "limit": {"type": "number", "description": "max connection lines to show (default 30, max 500)"},
         "include_loopback": {"type": "boolean", "description": "also show loopback-to-loopback connections (default false)"}}}},
    {"name": "route_table", "description": "Show this machine's IPv4 routing table: destination/prefix, netmask, gateway, interface and metric, with the default route explicitly marked (* and '<- DEFAULT ROUTE'). Cross-platform: parses 'route print -4' on Windows, 'ip route' on Linux and 'netstat -rn -f inet' on macOS. Use to find which gateway traffic actually takes, debug VPN or multi-homed routing problems, or check the metric priority of competing routes; for the path to one specific host use traceroute, for adapter IP config use network_interfaces (any OS) or network_info (Windows). Output: an aligned route list; unparseable or missing system tools return a clear message.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "firewall_status", "description": "Report whether the host firewall is enabled, per profile. Windows: 'netsh advfirewall show allprofiles' parsed into per-profile (Domain/Private/Public) ON/OFF lines plus a summary. Linux: 'ufw status' when ufw exists, otherwise the first chains and policies of 'iptables -L -n'. macOS: ApplicationFirewall global state via socketfilterfw. Use when an app cannot accept or make connections and the user asks 'is the firewall on?' or 'is something blocking this?'; for open listening ports use open_ports, for active sessions use active_connections. Never fails hard: missing tools or insufficient rights return an explanatory message.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "set_dns", "description": "Windows only. Set primary (and optional secondary) DNS server on a network adapter by its name from network_info, then flush the DNS cache. Requires administrator rights. Use after dns_test shows a faster resolver; to revert, set the adapter back to DHCP via netsh.",
     "inputSchema": {"type": "object", "properties": {
         "adapter": {"type": "string", "description": "adapter name from network_info, e.g. Ethernet"},
         "primary": {"type": "string", "description": "primary DNS IP, e.g. 1.1.1.1"},
         "secondary": {"type": "string", "description": "optional secondary DNS IP, e.g. 1.0.0.1"}},
         "required": ["adapter", "primary"]}},
    {"name": "flush_dns", "description": "Flush the OS DNS resolver cache (ipconfig /flushdns on Windows, resolvectl on Linux). Use after changing hosts entries or DNS servers, or when sites resolve incorrectly. Returns the command output.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "arp_table", "description": "Show this machine's local ARP cache: every recent IP-to-MAC mapping on the LAN with entry type (dynamic/static) and the NIC vendor resolved from the MAC's OUI prefix via a built-in table of ~30 common vendors (Apple, Samsung, Intel, Xiaomi, Huawei, TP-Link, Cisco, Raspberry Pi, ASUS, Google, Espressif and more). Cross-platform: parses 'arp -a' on Windows/macOS and 'ip neigh' on Linux; multicast and broadcast entries are filtered out. Use to see which devices this machine has recently talked to and what hardware they are - ideal right after subnet_scan to put vendor names to discovered IPs. Output: aligned table 'IP MAC VENDOR TYPE'; an empty cache or a missing system command returns a clear message. No parameters.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "dns_propagation", "description": "Check DNS propagation for a name: resolve it against 8 public resolvers in parallel (Cloudflare 1.1.1.1/1.0.0.1, Google 8.8.8.8/8.8.4.4, Quad9 9.9.9.9/9.9.9.11, OpenDNS 208.67.222.222, Yandex 77.88.8.8) via raw DNS queries, then compare the answer sets. Output: one 'resolver (IP): N ms - answers' line per server plus a final 'Consistent: YES/NO' verdict - NO means propagation is still in progress or answers intentionally differ (geo-DNS/round-robin). Use right after changing DNS records to see whether the change is visible worldwide; to query one specific resolver use dns_lookup, to compare resolver speed only use dns_test. Unreachable resolvers are reported with their error instead of failing the whole check.",
     "inputSchema": {"type": "object", "properties": {
         "domain": {"type": "string", "description": "domain name to check, e.g. example.com"},
         "record_type": {"type": "string", "enum": ["A", "AAAA", "MX", "TXT", "NS", "CNAME"], "description": "DNS record type to compare across resolvers (default A)"}},
         "required": ["domain"]}},
    {"name": "http_benchmark", "description": "Benchmark an HTTP(S) endpoint by sending N sequential requests (default 10, max 50) with HEAD or GET and computing latency statistics: min / p50 / p95 / max / mean in ms, plus the success rate and the distribution of HTTP status codes (4xx/5xx count as answered requests, network failures counted separately). Adds https:// when no scheme is given. Use to spot slow or flaky endpoints, compare performance before/after a deploy, or measure real-world response times; for a single one-off check with response headers use http_check, for raw download bandwidth use speed_test. Output: labelled stat lines, e.g. 'Latency ms: min 40 / p50 55 / p95 120 / max 300 / mean 62'.",
     "inputSchema": {"type": "object", "properties": {
         "url": {"type": "string", "description": "URL to benchmark, e.g. https://api.example.com/health"},
         "requests": {"type": "number", "description": "number of requests to send (default 10, max 50)"},
         "method": {"type": "string", "enum": ["HEAD", "GET"], "description": "HTTP method (default HEAD - lightweight, no body)"},
         "timeout": {"type": "number", "description": "per-request timeout in seconds (default 10)"}},
         "required": ["url"]}},
    {"name": "port_watch", "description": "Watch a single TCP port on a host for state changes by probing it every 'interval' seconds until the 'timeout' budget expires. This is a BOUNDED blocking watch: the tool call blocks for up to 'timeout' seconds (default 30, max 300) and then reports everything it saw. Use to monitor a service while it is being deployed, restarted or failover-tested - e.g. confirm a web server actually goes down and comes back during a restart. Do NOT use for a one-off connectivity check - use port_check instead; do NOT use for long-term or unattended monitoring - use an external watchdog/monitoring system for that. Returns: the initial state (open/closed), one timestamped (HH:MM:SS) line per open<->closed transition, a final summary ('состояние не менялось' or the number of transitions) with the final state and total watch duration; an error when host or port is missing.",
     "inputSchema": {"type": "object", "properties": {
         "host": {"type": "string", "description": "IP or hostname to watch"},
         "port": {"type": "number", "description": "TCP port number, e.g. 80"},
         "interval": {"type": "number", "description": "seconds between probes (default 2, clamped 1-30)"},
         "timeout": {"type": "number", "description": "total watch budget in seconds - the call blocks this long (default 30, clamped 5-300)"}},
         "required": ["host", "port"]}},
    {"name": "mdns_discover", "description": "Discover mDNS/Bonjour services on the local network by sending a raw DNS PTR query to the multicast group 224.0.0.251:5353 and collecting responses for 'timeout' seconds - no port scanning needed. By default queries '_services._dns-sd._udp.local' to enumerate all advertised service types; pass a specific type like '_http._tcp.local' or '_ipp._tcp.local' to find instances of it (printers, AirPlay, Chromecast, HTTP devices). Use to find devices that announce themselves on the LAN. Do NOT use for host discovery by IP range - use subnet_scan; do NOT use for internet-wide queries - mDNS only sees the local broadcast domain (link-local multicast does not cross routers/VLANs). Returns: discovered service instance names grouped by service type, with host:port from SRV records and resolved IPv4/IPv6 addresses where advertised; on timeout with no responders, an honest message that multicast may be filtered on this network.",
     "inputSchema": {"type": "object", "properties": {
         "timeout": {"type": "number", "description": "seconds to listen for responses (default 5, clamped 2-30)"},
         "service": {"type": "string", "description": "service type to query, e.g. _http._tcp.local (default _services._dns-sd._udp.local = enumerate all types)"}}}},
    {"name": "http_security_headers", "description": "Grade a website's HTTP security headers: fetches the URL once and checks for Strict-Transport-Security, Content-Security-Policy, X-Frame-Options (frame-ancestors inside CSP counts as a substitute), X-Content-Type-Options, Referrer-Policy and Permissions-Policy, then gives a letter grade A-F. Use for quick security posture checks of your own sites or before trusting a service. Do NOT use for response body analysis or status/timing checks (use http_check) or for TLS certificate validation (use ssl_check) - this looks at headers only. Returns: per-header present/missing lines with truncated values, plus a final 'Оценка: A-F (N/6 заголовков)'; a failed request returns a clear error.",
     "inputSchema": {"type": "object", "properties": {
         "url": {"type": "string", "description": "URL or bare domain to check, e.g. example.com"}},
         "required": ["url"]}},
    {"name": "email_dns_health", "description": "Check a domain's email security DNS records: MX (mail servers), SPF (v=spf1 TXT - detects the multiple-SPF-records misconfiguration) and DMARC (_dmarc.<domain> TXT). NXDOMAIN is handled gracefully as 'no records', not an error. Use when mail delivery or spoofing protection matters: setting up a domain, auditing why mail lands in spam. Do NOT use for general record lookups (use dns_lookup with any record type) or propagation checks across resolvers (use dns_propagation). Returns: MX list, SPF record or 'not found' note, DMARC record or 'not found' note; per-section errors are reported inline without failing the whole check.",
     "inputSchema": {"type": "object", "properties": {
         "domain": {"type": "string", "description": "domain to check, e.g. example.com"},
         "server": {"type": "string", "description": "DNS resolver to query (default 8.8.8.8)"}},
         "required": ["domain"]}},
]

# MCP annotations: помогают клиенту понять безопасность инструментов
_ANNOTATIONS = {
    "ping_host": {"readOnlyHint": True, "destructiveHint": False},
    "port_check": {"readOnlyHint": True, "destructiveHint": False},
    "port_scan": {"readOnlyHint": True, "destructiveHint": False},
    "public_ip": {"readOnlyHint": True, "destructiveHint": False},
    "speed_test": {"readOnlyHint": True, "destructiveHint": False},
    "dns_test": {"readOnlyHint": True, "destructiveHint": False},
    "dns_lookup": {"readOnlyHint": True, "destructiveHint": False},
    "reverse_dns": {"readOnlyHint": True, "destructiveHint": False},
    "traceroute": {"readOnlyHint": True, "destructiveHint": False},
    "http_check": {"readOnlyHint": True, "destructiveHint": False},
    "ssl_check": {"readOnlyHint": True, "destructiveHint": False},
    "subnet_scan": {"readOnlyHint": True, "destructiveHint": False},
    "wake_on_lan": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True},
    "ip_info": {"readOnlyHint": True, "destructiveHint": False},
    "network_interfaces": {"readOnlyHint": True, "destructiveHint": False},
    "net_quality": {"readOnlyHint": True, "destructiveHint": False},
    "banner_grab": {"readOnlyHint": True, "destructiveHint": False},
    "whois": {"readOnlyHint": True, "destructiveHint": False},
    "wifi_scan": {"readOnlyHint": True, "destructiveHint": False},
    "wifi_passwords": {"readOnlyHint": True, "destructiveHint": False},
    "network_info": {"readOnlyHint": True, "destructiveHint": False},
    "open_ports": {"readOnlyHint": True, "destructiveHint": False},
    "active_connections": {"readOnlyHint": True, "destructiveHint": False},
    "route_table": {"readOnlyHint": True, "destructiveHint": False},
    "firewall_status": {"readOnlyHint": True, "destructiveHint": False},
    "set_dns": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True},
    "flush_dns": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True},
    "arp_table": {"readOnlyHint": True, "destructiveHint": False},
    "dns_propagation": {"readOnlyHint": True, "destructiveHint": False},
    "http_benchmark": {"readOnlyHint": True, "destructiveHint": False},
    "port_watch": {"readOnlyHint": True, "destructiveHint": False},
    "mdns_discover": {"readOnlyHint": True, "destructiveHint": False},
    "http_security_headers": {"readOnlyHint": True, "destructiveHint": False},
    "email_dns_health": {"readOnlyHint": True, "destructiveHint": False},
}

for _tool in TOOLS:
    _tool["annotations"] = _ANNOTATIONS.get(
        _tool["name"], {"readOnlyHint": True, "destructiveHint": False})

HANDLERS = {
    "ping_host": tool_ping_host,
    "port_check": tool_port_check,
    "port_scan": tool_port_scan,
    "public_ip": tool_public_ip,
    "speed_test": tool_speed_test,
    "dns_test": tool_dns_test,
    "dns_lookup": tool_dns_lookup,
    "reverse_dns": tool_reverse_dns,
    "traceroute": tool_traceroute,
    "http_check": tool_http_check,
    "ssl_check": tool_ssl_check,
    "subnet_scan": tool_subnet_scan,
    "wake_on_lan": tool_wake_on_lan,
    "ip_info": tool_ip_info,
    "network_interfaces": tool_network_interfaces,
    "net_quality": tool_net_quality,
    "banner_grab": tool_banner_grab,
    "whois": tool_whois,
    "wifi_scan": tool_wifi_scan,
    "wifi_passwords": tool_wifi_passwords,
    "network_info": tool_network_info,
    "open_ports": tool_open_ports,
    "active_connections": tool_active_connections,
    "route_table": tool_route_table,
    "firewall_status": tool_firewall_status,
    "set_dns": tool_set_dns,
    "flush_dns": tool_flush_dns,
    "arp_table": tool_arp_table,
    "dns_propagation": tool_dns_propagation,
    "http_benchmark": tool_http_benchmark,
    "port_watch": tool_port_watch,
    "mdns_discover": tool_mdns_discover,
    "http_security_headers": tool_http_security_headers,
    "email_dns_health": tool_email_dns_health,
}


# --------------------------------------------------------------------------- #
#  JSON-RPC plumbing
# --------------------------------------------------------------------------- #
def send(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def handle(msg):
    method = msg.get("method", "")
    mid = msg.get("id")

    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION}}})
    elif method == "notifications/initialized":
        pass
    elif method == "ping":
        send({"jsonrpc": "2.0", "id": mid, "result": {}})
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}})
    elif method == "tools/call":
        params = msg.get("params", {})
        name = params.get("name", "")
        args = params.get("arguments", {}) or {}
        handler = HANDLERS.get(name)
        if not handler:
            send({"jsonrpc": "2.0", "id": mid,
                  "result": err_result("Неизвестный инструмент: " + name)})
            return
        try:
            send({"jsonrpc": "2.0", "id": mid, "result": handler(args)})
        except Exception as exc:
            send({"jsonrpc": "2.0", "id": mid, "result": err_result(str(exc)[:500])})
    else:
        if mid is not None:
            send({"jsonrpc": "2.0", "id": mid,
                  "error": {"code": -32601, "message": "Method not found: " + method}})


def main():
    if sys.stdin.isatty():
        print(f"{SERVER_NAME} {SERVER_VERSION}")
        print("Это MCP-сервер: он работает через AI-клиент (Claude Desktop, Cursor и др.),")
        print("а не сам по себе. Добавьте его в конфиг клиента — пример в README.md:")
        print()
        print('  "mcpServers": {')
        print('    "net-admin": {')
        print('      "command": "python",')
        print(f'      "args": ["{os.path.abspath(__file__)}"]')
        print("    }")
        print("  }")
        print()
        input("Нажмите Enter для выхода...")
        return
    sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.write(f"{SERVER_NAME} {SERVER_VERSION} running (stdio)\n")
    sys.stderr.flush()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        try:
            handle(msg)
        except Exception as exc:
            sys.stderr.write(f"handle error: {exc}\n")
            sys.stderr.flush()


if __name__ == "__main__":
    main()
