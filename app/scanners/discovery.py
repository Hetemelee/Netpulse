import asyncio
import ctypes
import ipaddress
import platform
import re
import socket
import struct
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from app.config import get_settings
from app.scanners.oui_lookup import lookup_vendor, normalize_mac


DEFAULT_DISCOVERY_PORTS = [
    21, 22, 23, 25, 53, 80, 135, 139, 161, 389, 443,
    445, 515, 631, 3306, 3389, 4443, 5432, 5985, 5986,
    8080, 8291, 8443, 9100,
]

# Canlılık kontrolü: Switch, Router, Firewall yönetim portları ve standart servisler
LIVENESS_TCP_PORTS = [22, 23, 80, 443, 8080, 8443, 4443, 8291, 445, 5985, 135, 3389, 9100]


@dataclass
class HostDiscoveryResult:
    ip_address: str
    is_alive: bool = False
    latency_ms: Optional[float] = None
    hostname: Optional[str] = None
    fqdn: Optional[str] = None
    mac_address: Optional[str] = None
    vendor: Optional[str] = None
    open_ports: list[int] = field(default_factory=list)
    port_banners: dict[str, str] = field(default_factory=dict)
    snmp_sys_descr: Optional[str] = None
    snmp_sys_name: Optional[str] = None
    snmp_data: dict[str, Any] = field(default_factory=dict)
    web_fingerprint: dict[str, Any] = field(default_factory=dict)


def get_default_gateways() -> list[str]:
    """Sistemin yerel varsayılan ağ geçitlerini (Default Gateway) tespit eder."""
    gateways: set[str] = set()
    system = platform.system().lower()
    if system == "windows":
        try:
            import subprocess
            out = subprocess.check_output(
                "route print 0.0.0.0", shell=True, text=True, stderr=subprocess.DEVNULL, timeout=2
            )
            for line in out.splitlines():
                parts = line.strip().split()
                if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    gateways.add(parts[2])
        except Exception:
            pass
    elif system == "linux":
        try:
            with open("/proc/net/route", "r", encoding="utf-8", errors="ignore") as f:
                for line in f.readlines()[1:]:
                    parts = line.strip().split()
                    if len(parts) >= 3 and parts[1] == "00000000":
                        gw_hex = parts[2]
                        gw_ip = socket.inet_ntoa(struct.pack("<L", int(gw_hex, 16)))
                        gateways.add(gw_ip)
        except Exception:
            pass
    return list(gateways)


def expand_cidr(
    cidr: str,
    max_hosts: Optional[int] = None,
    prioritize_gateways: bool = False,
) -> list[str]:
    """
    Tekil IP, CIDR veya virgülle ayrılmış çoklu CIDR/IP ifadelerini
    (örn. '192.168.1.0/24, 10.0.0.0/24') taranabilir IP listesine dönüştürür.
    prioritize_gateways=True ise .1 ve .254 adresleri listenin en başına alınır.
    """
    settings = get_settings()
    limit = max_hosts or settings.max_cidr_hosts
    tokens = [t.strip() for t in re.split(r"[,;\s\n\r]+", cidr.strip()) if t.strip()]

    all_hosts: list[str] = []
    seen: set[str] = set()

    for token in tokens:
        try:
            net = ipaddress.ip_network(token, strict=False)
            if net.num_addresses == 1:
                ip_str = str(net.network_address)
                if ip_str not in seen:
                    seen.add(ip_str)
                    all_hosts.append(ip_str)
            elif net.num_addresses == 2:
                for ip in net:
                    ip_str = str(ip)
                    if ip_str not in seen:
                        seen.add(ip_str)
                        all_hosts.append(ip_str)
            else:
                for ip in net.hosts():
                    ip_str = str(ip)
                    if ip_str not in seen:
                        seen.add(ip_str)
                        all_hosts.append(ip_str)
        except ValueError:
            continue

    if prioritize_gateways:
        # .1 ve .254 ile biten router/switch IP'lerini öne al
        priority_ips: list[str] = []
        regular_ips: list[str] = []
        for ip_str in all_hosts:
            if ip_str.endswith(".1") or ip_str.endswith(".254"):
                priority_ips.append(ip_str)
            else:
                regular_ips.append(ip_str)
        all_hosts = priority_ips + regular_ips

    return all_hosts[:limit]


def _windows_send_arp(ip_str: str) -> Optional[str]:
    """Windows iphlpapi.SendARP ile sürücü gerektirmeden yerel alt ağda L2 MAC çözer."""
    if platform.system().lower() != "windows":
        return None
    try:
        ip_obj = ipaddress.IPv4Address(ip_str)
        if ip_obj.is_loopback:
            return None
        dest_ip = struct.unpack("<I", ip_obj.packed)[0]
        mac_buf = (ctypes.c_ubyte * 6)()
        mac_len = ctypes.c_ulong(6)
        iphlpapi = ctypes.windll.iphlpapi
        ret = iphlpapi.SendARP(ctypes.c_uint32(dest_ip), ctypes.c_uint32(0), mac_buf, ctypes.byref(mac_len))
        if ret == 0 and mac_len.value == 6:
            mac = ":".join(f"{b:02X}" for b in mac_buf)
            return normalize_mac(mac)
    except Exception:
        return None
    return None


def _read_arp_cache_sync() -> dict[str, str]:
    """İşletim sisteminin ARP önbelleğinden IP -> MAC eşlemesini okur."""
    arp_map: dict[str, str] = {}
    system = platform.system().lower()
    try:
        if system == "linux":
            with open("/proc/net/arp", "r", encoding="utf-8", errors="ignore") as f:
                for line in f.readlines()[1:]:
                    parts = line.split()
                    if len(parts) >= 4:
                        mac = normalize_mac(parts[3])
                        if mac:
                            arp_map[parts[0]] = mac
            return arp_map
    except OSError:
        pass

    try:
        import subprocess
        out = subprocess.check_output(["arp", "-a"], text=True, stderr=subprocess.DEVNULL, timeout=3)
        pattern = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F:-]{11,17})")
        for match in pattern.finditer(out):
            ip, raw_mac = match.group(1), match.group(2)
            mac = normalize_mac(raw_mac)
            if mac:
                arp_map[ip] = mac
    except Exception:
        pass
    return arp_map


async def resolve_mac_address(ip_str: str, arp_cache: Optional[dict[str, str]] = None) -> Optional[str]:
    """L2 ARP veya işletim sistemi ARP tablosundan MAC adresini bulur."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_loopback or ip_obj.is_multicast or ip_obj.is_unspecified:
            return None
    except ValueError:
        return None

    if arp_cache and ip_str in arp_cache:
        return arp_cache[ip_str]

    mac = await asyncio.to_thread(_windows_send_arp, ip_str)
    if mac:
        return mac

    fresh_cache = await asyncio.to_thread(_read_arp_cache_sync)
    return fresh_cache.get(ip_str)


async def icmp_ping(ip_str: str, timeout_sec: float = 1.2) -> tuple[bool, Optional[float]]:
    """Asenkron ICMP ping ile cihaz canlılık ve gecikme kontrolü."""
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(max(200, int(timeout_sec * 1000))), ip_str]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(round(timeout_sec)))), ip_str]

    start = time.perf_counter()
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_sec + 1.0)
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        if proc.returncode == 0:
            text = stdout.decode("utf-8", errors="ignore")
            m = re.search(r"(?:time|süre)[=<]\s*([0-9]+(?:[.,][0-9]+)?)\s*ms", text, re.IGNORECASE)
            if m:
                return True, float(m.group(1).replace(",", "."))
            return True, elapsed_ms
    except Exception:
        pass
    return False, None


async def _tcp_probe_port(
    ip_str: str,
    port: int,
    timeout_sec: float,
    grab_banner: bool = False,
) -> tuple[bool, Optional[str]]:
    """Tek bir TCP portunu asenkron test eder ve servis banner'ı okur."""
    try:
        conn = asyncio.open_connection(ip_str, port)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout_sec)
        banner: Optional[str] = None
        try:
            if grab_banner:
                if port == 22:
                    data = await asyncio.wait_for(reader.read(256), timeout=0.6)
                    banner = data.decode("utf-8", errors="ignore").strip()
                elif port in (80, 8080):
                    writer.write(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
                    await writer.drain()
                    data = await asyncio.wait_for(reader.read(512), timeout=0.6)
                    text = data.decode("utf-8", errors="ignore")
                    for line in text.splitlines():
                        if line.lower().startswith("server:"):
                            banner = line.strip()
                            break
                    if not banner and text:
                        banner = text.splitlines()[0][:120]
        except Exception:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
        return True, banner
    except Exception:
        return False, None


async def probe_snmp_liveness(
    ip_str: str,
    communities: Optional[list[str]] = None,
    timeout_sec: float = 0.8,
) -> tuple[bool, Optional[str], Optional[float], Optional[str]]:
    """
    ICMP kapalı olan ağ cihazlarına doğrudan UDP 161 (SNMP) üzerinden
    sysDescr (1.3.6.1.2.1.1.1.0) ve sysName (1.3.6.1.2.1.1.5.0) sorgusu atarak canlılık testi yapar.
    Dönüş: (is_alive, sys_descr, elapsed_ms, sys_name)
    """
    import pysnmp.hlapi.v3arch.asyncio as snmp

    engine = snmp.SnmpEngine()
    comm_list = list(dict.fromkeys(communities or ["public"]))
    t0 = time.perf_counter()
    try:
        target = await snmp.UdpTransportTarget.create((ip_str, 161), timeout=timeout_sec, retries=0)
        ctx = snmp.ContextData()
        for comm in comm_list:
            auth_data = snmp.CommunityData(comm, mpModel=1)
            try:
                err_ind, err_stat, _, var_binds = await asyncio.wait_for(
                    snmp.get_cmd(
                        engine,
                        auth_data,
                        target,
                        ctx,
                        snmp.ObjectType(snmp.ObjectIdentity("1.3.6.1.2.1.1.1.0")),
                        snmp.ObjectType(snmp.ObjectIdentity("1.3.6.1.2.1.1.5.0")),
                    ),
                    timeout=timeout_sec + 0.3,
                )
                if not err_ind and not err_stat and var_binds:
                    val_descr = (
                        str(var_binds[0][1]).strip()
                        if len(var_binds) > 0 and not isinstance(var_binds[0][1], (snmp.NoSuchObject, snmp.NoSuchInstance))
                        else None
                    )
                    val_name = (
                        str(var_binds[1][1]).strip()
                        if len(var_binds) > 1 and not isinstance(var_binds[1][1], (snmp.NoSuchObject, snmp.NoSuchInstance))
                        else None
                    )
                    elapsed = round((time.perf_counter() - t0) * 1000, 2)
                    return True, val_descr, elapsed, val_name
            except Exception:
                continue
    except Exception:
        pass
    finally:
        try:
            engine.close_dispatcher()
        except Exception:
            pass
    return False, None, None, None


async def probe_web_ssl_banner(ip_str: str, port: int, timeout_sec: float = 1.2) -> dict[str, Any]:
    """
    HTTP/HTTPS portlarına SSL doğrulaması olmadan (verify=False) istek atarak
    HTML title, Server header, Location redirect ve SSL sertifikası (CN/Org) bilgilerini çeker.
    """
    def _probe_sync() -> dict[str, Any]:
        info: dict[str, Any] = {}
        # 1. SSL Sertifikası
        if port in (443, 8443, 4443):
            try:
                import ssl
                from cryptography import x509
                from cryptography.hazmat.backends import default_backend

                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((ip_str, port), timeout=timeout_sec) as sock:
                    with ctx.wrap_socket(sock) as ssock:
                        der = ssock.getpeercert(binary_form=True)
                        if der:
                            cert = x509.load_der_x509_certificate(der, default_backend())
                            info["ssl_subject"] = cert.subject.rfc4514_string()
                            info["ssl_issuer"] = cert.issuer.rfc4514_string()
            except Exception:
                pass

        # 2. HTTP / HTTPS İstek
        import ssl
        import urllib.request

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ctx))
        proto_candidates = ["https", "http"] if port in (443, 8443, 4443) else ["http"]
        for proto in proto_candidates:
            try:
                url = f"{proto}://{ip_str}:{port}/"
                req = urllib.request.Request(url, headers={"User-Agent": "NetPulse-Probe/1.0"})
                try:
                    resp = opener.open(req, timeout=timeout_sec)
                    server = resp.headers.get("Server")
                    loc = resp.headers.get("Location")
                    body = resp.read(2048).decode("utf-8", errors="ignore")
                    m_title = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
                    title = m_title.group(1).strip() if m_title else None
                    if server:
                        info["server"] = server
                    if loc:
                        info["location"] = loc
                    if title:
                        info["title"] = title[:120]
                    break
                except urllib.error.HTTPError as he:
                    server = he.headers.get("Server")
                    loc = he.headers.get("Location")
                    if server:
                        info["server"] = server
                    if loc:
                        info["location"] = loc
                    break
            except Exception:
                continue

        return info

    return await asyncio.to_thread(_probe_sync)


async def scan_tcp_ports(
    ip_str: str,
    ports: Optional[list[int]] = None,
    timeout_sec: float = 0.8,
) -> tuple[list[int], dict[str, str]]:
    """Belirtilen port listesini eşzamanlı olarak tarar."""
    target_ports = ports or DEFAULT_DISCOVERY_PORTS
    banner_ports = {22, 23, 80, 8080, 4443, 8443}

    async def _probe(p: int):
        is_open, banner = await _tcp_probe_port(ip_str, p, timeout_sec, grab_banner=(p in banner_ports))
        return p, is_open, banner

    results = await asyncio.gather(*(_probe(p) for p in target_ports))
    open_ports: list[int] = []
    banners: dict[str, str] = {}
    for port, is_open, banner in results:
        if is_open:
            open_ports.append(port)
            if banner:
                banners[str(port)] = banner
    open_ports.sort()
    return open_ports, banners


PC_HOSTNAME_PATTERNS = (
    "-pc", "_pc", "desktop-", "desktop_", "laptop-", "laptop_", "win-", "win_",
    "-laptop", "-dt", "-nb", "-ws", "workstation", "notebook", "bilgisayar", "istemci",
    "dellpro", "thinkpad", "probook", "latitude", "optiplex", "vostro", "pavilion", "surface"
)


def _is_network_storage_vendor(vendor: Optional[str]) -> bool:
    if not vendor:
        return False
    v = vendor.lower()
    keywords = (
        "synology", "qnap", "asustor", "watchguard", "fortinet", "fortigate",
        "cisco", "ruijie", "mikrotik", "routeros", "ubiquiti", "unifi", "edgeos",
        "aruba", "procurve", "juniper", "junos", "zyxel", "draytek", "pfsense",
        "opnsense", "checkpoint", "sophos", "sonicwall", "huawei enterprise",
        "tp-link omada", "palo alto"
    )
    return any(k in v for k in keywords)


def _fcrdns_lookup_sync(ip_str: str, vendor: Optional[str] = None) -> tuple[Optional[str], Optional[str]]:
    """
    İleri Doğrulamalı Ters DNS (Forward-Confirmed Reverse DNS - FCrDNS).
    1. Reverse DNS (PTR) sorgusu ile FQDN ve kısa hostname alır.
    2. Gelen FQDN/hostname için forward DNS (A kaydı) sorgusu yapar.
       Eğer forward sorgu aynı IP adresine dönmüyorsa bayat PTR kaydını reddeder.
    3. Cihazın MAC OUI üreticisi bir ağ veya NAS cihazına aitken (Synology, WatchGuard vb.)
       gelen PTR adı PC/laptop kalıpları içeriyorsa (-pc, desktop-, dellpro vb.) bayat kaydı reddeder.
    """
    if ip_str == "127.0.0.1":
        def _local_names() -> tuple[Optional[str], Optional[str]]:
            return socket.gethostname(), socket.getfqdn()

        try:
            return _local_names()
        except Exception:
            host = socket.gethostname()
            return host, host

    try:
        fqdn, _, _ = socket.gethostbyaddr(ip_str)
    except Exception:
        return None, None

    if not fqdn:
        return None, None

    # 1. Forward DNS doğrulaması (FCrDNS): Hostname tekrar IP'ye çözülmeli ve aynı IP olmalı
    try:
        forward_ip = socket.gethostbyname(fqdn)
        if forward_ip != ip_str:
            return None, None
    except Exception:
        # Forward lookup başarısızsa (stale PTR kaydı) reddet
        return None, None

    short = fqdn.split(".")[0] if fqdn else None
    test_short = (short or "").lower()
    test_fqdn = fqdn.lower()

    # 2. Ağ veya NAS cihazı ise PC formatındaki isimleri kesinlikle reddet
    if _is_network_storage_vendor(vendor):
        if any(pat in test_short or pat in test_fqdn for pat in PC_HOSTNAME_PATTERNS):
            return None, None

    return short, fqdn


async def resolve_hostname(
    ip_str: str,
    timeout_sec: float = 1.0,
    vendor: Optional[str] = None,
) -> tuple[Optional[str], Optional[str]]:
    """Ters DNS (PTR) kaydı üzerinden FCrDNS korumalı hostname ve FQDN çözer."""
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(_fcrdns_lookup_sync, ip_str, vendor),
            timeout=timeout_sec,
        )
    except Exception:
        return None, None


async def discover_host(
    ip_str: str,
    enable_ping: bool = True,
    enable_arp: bool = True,
    enable_port_scan: bool = True,
    ports: Optional[list[int]] = None,
    arp_cache: Optional[dict[str, str]] = None,
    snmp_communities: Optional[list[str]] = None,
    fast_network_mode: bool = False,
) -> HostDiscoveryResult:
    """
    Tek bir IP adresi için Ping + ARP + Liveness TCP + SNMP UDP 161 + Web/SSL parmak izi keşfi çalıştırır.
    Ping'e kapalı switch ve firewall'lar doğrudan TCP ve SNMP yoklamasıyla yakalanır.
    """
    settings = get_settings()
    result = HostDiscoveryResult(ip_address=ip_str)

    # 1. ICMP Ping
    if enable_ping:
        alive, latency = await icmp_ping(ip_str, timeout_sec=settings.ping_timeout_sec)
        if alive:
            result.is_alive = True
            result.latency_ms = latency

    # 2. ARP MAC Çözümleme (Yerel alt ağda ping kapalı olsa bile yakalar)
    if enable_arp:
        mac = await resolve_mac_address(ip_str, arp_cache=arp_cache)
        if mac:
            result.mac_address = mac
            result.vendor = lookup_vendor(mac)
            result.is_alive = True

    # 3. No-Ping Discovery: Ping ve ARP yoksa veya kapalıysa Doğrudan TCP ve SNMP 161 Yoklaması
    if not result.is_alive:
        t0 = time.perf_counter()

        # 3a. Hızlı TCP Liveness Probe (Port 22, 23, 80, 443, 8080, 8443, 4443, 8291, vb.)
        probe_ports = [80, 443, 8080, 22, 23, 8291] if fast_network_mode else LIVENESS_TCP_PORTS
        probe_tasks = [_tcp_probe_port(ip_str, p, settings.port_timeout_sec, False) for p in probe_ports]

        # 3b. Doğrudan UDP SNMP 161 Yoklaması
        snmp_task = probe_snmp_liveness(ip_str, communities=snmp_communities, timeout_sec=0.8)

        # Eşzamanlı yokla
        all_probes = await asyncio.gather(*probe_tasks, snmp_task, return_exceptions=True)
        tcp_outcomes = all_probes[:-1]
        snmp_outcome = all_probes[-1]

        # TCP canlılık kontrolü
        open_live_ports = []
        for p, out in zip(probe_ports, tcp_outcomes):
            if isinstance(out, tuple) and out[0]:
                open_live_ports.append(p)
                result.is_alive = True

        if open_live_ports:
            result.open_ports.extend(open_live_ports)
            result.latency_ms = round((time.perf_counter() - t0) * 1000, 2)

        # SNMP canlılık kontrolü
        if isinstance(snmp_outcome, tuple) and snmp_outcome[0]:
            result.is_alive = True
            result.snmp_sys_descr = snmp_outcome[1]
            if len(snmp_outcome) > 3 and snmp_outcome[3]:
                result.snmp_sys_name = snmp_outcome[3]
            if 161 not in result.open_ports:
                result.open_ports.append(161)
            if result.latency_ms is None:
                result.latency_ms = snmp_outcome[2]

    if not result.is_alive:
        return result

    # 4. Canlıysa: Detaylı Port Taraması + FCrDNS Ters DNS
    target_scan_ports = ports or (
        [22, 23, 80, 443, 161, 8080, 8443, 4443, 8291] if fast_network_mode else DEFAULT_DISCOVERY_PORTS
    )

    tasks = [resolve_hostname(ip_str, timeout_sec=1.0, vendor=result.vendor)]
    if enable_port_scan:
        tasks.append(scan_tcp_ports(ip_str, ports=target_scan_ports, timeout_sec=settings.port_timeout_sec))

    gathered = await asyncio.gather(*tasks, return_exceptions=True)
    if not isinstance(gathered[0], Exception):
        result.hostname, result.fqdn = gathered[0]
    if enable_port_scan and len(gathered) > 1 and not isinstance(gathered[1], Exception):
        scanned_open, scanned_banners = gathered[1]
        combined = set(result.open_ports) | set(scanned_open)
        result.open_ports = sorted(combined)
        result.port_banners.update(scanned_banners)

    # 5. Web ve SSL Sertifikası Parmak İzi Analizi (80, 443, 8080, 8443, 4443)
    web_ports = set(result.open_ports) & {80, 443, 8080, 8443, 4443}
    if web_ports:
        web_tasks = [probe_web_ssl_banner(ip_str, wp, timeout_sec=1.0) for wp in web_ports]
        web_results = await asyncio.gather(*web_tasks, return_exceptions=True)
        for wp, w_res in zip(web_ports, web_results):
            if isinstance(w_res, dict) and w_res:
                result.web_fingerprint[str(wp)] = w_res
                # Banners içine özet olarak ekle
                summary_parts = []
                if "server" in w_res:
                    summary_parts.append(f"Server: {w_res['server']}")
                if "location" in w_res:
                    summary_parts.append(f"Loc: {w_res['location']}")
                if "title" in w_res:
                    summary_parts.append(f"Title: {w_res['title']}")
                if "ssl_subject" in w_res:
                    summary_parts.append(f"SSL: {w_res['ssl_subject']}")
                if summary_parts:
                    result.port_banners[str(wp)] = " | ".join(summary_parts)

    # 6. MAC yoksa son kez ARP önbelleğini kontrol et
    if enable_arp and not result.mac_address:
        mac = await resolve_mac_address(ip_str)
        if mac:
            result.mac_address = mac
            result.vendor = lookup_vendor(mac)

    return result


def get_local_ipv4_subnets() -> list[dict[str, str]]:
    """
    Bu makinenin aktif IPv4 ağ arayüzlerinden taranabilir yerel CIDR alt ağlarını tespit eder.
    Kullanıcının tarama başlatırken ağ aralığını tek tıkla seçebilmesi için kullanılır.
    """
    suggestions: list[dict[str, str]] = []
    seen_cidrs: set[str] = set()

    if platform.system().lower() == "windows":
        try:
            iphlpapi = ctypes.windll.iphlpapi
            size = ctypes.c_ulong(0)
            iphlpapi.GetIpAddrTable(None, ctypes.byref(size), False)
            if size.value > 0:
                buf = (ctypes.c_ubyte * size.value)()
                rc = iphlpapi.GetIpAddrTable(buf, ctypes.byref(size), False)
                if rc == 0:
                    num_entries = struct.unpack_from("<I", buf, 0)[0]
                    for idx in range(num_entries):
                        offset = 4 + idx * 24
                        if offset + 12 > len(buf):
                            break
                        addr_bytes = bytes(buf[offset : offset + 4])
                        mask_bytes = bytes(buf[offset + 8 : offset + 12])
                        ip_obj = ipaddress.IPv4Address(addr_bytes)
                        mask_obj = ipaddress.IPv4Address(mask_bytes)
                        if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified:
                            continue
                        iface = ipaddress.IPv4Interface(f"{ip_obj}/{mask_obj}")
                        net = iface.network
                        if net.prefixlen < 22:
                            net = ipaddress.IPv4Interface(f"{ip_obj}/24").network
                        cidr_str = str(net)
                        if cidr_str not in seen_cidrs:
                            seen_cidrs.add(cidr_str)
                            suggestions.append({
                                "ip": str(ip_obj),
                                "cidr": cidr_str,
                                "label": f"Yerel Ağ ({cidr_str})",
                            })
        except Exception:
            pass

    if not suggestions:
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                ip_str = info[4][0]
                ip_obj = ipaddress.IPv4Address(ip_str)
                if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified:
                    continue
                cidr_str = str(ipaddress.IPv4Interface(f"{ip_obj}/24").network)
                if cidr_str not in seen_cidrs:
                    seen_cidrs.add(cidr_str)
                    suggestions.append({
                        "ip": ip_str,
                        "cidr": cidr_str,
                        "label": f"Yerel Ağ ({cidr_str})",
                    })
        except Exception:
            pass

    suggestions.append({
        "ip": "127.0.0.1",
        "cidr": "127.0.0.1/32",
        "label": "Bu Bilgisayar (127.0.0.1/32)",
    })
    return suggestions
