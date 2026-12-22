import re
from typing import Any, Optional

from app.scanners.oui_lookup import is_network_oui_vendor


DEVICE_TYPE_NETWORK = "Switch / Router / Firewall"

NETWORK_KEYWORDS = (
    "switch",
    "router",
    "firewall",
    "fortigate",
    "fortios",
    "watchguard",
    "ruijie",
    "cisco",
    "ios xe",
    "ios",
    "nx-os",
    "junos",
    "mikrotik",
    "routeros",
    "aruba",
    "procurve",
    "arubaos",
    "ubiquiti",
    "edgeos",
    "unifi",
    "zyxel",
    "draytek",
    "pfsense",
    "opnsense",
    "web_switch",
    "omada",
    "openwrt",
    "winbox",
    "catalyst",
    "linksys",
    "sonicwall",
    "sophos",
    "palo alto",
    "h3c",
    "d-link",
    "netgear",
)

PRINTER_VENDORS = (
    "kyocera",
    "epson",
    "canon",
    "brother",
    "ricoh",
    "xerox",
    "lexmark",
)

STORAGE_VENDORS = ("synology", "qnap", "netapp", "truenas")


class ClassificationResult:
    """Geriye dönük uyumluluk için (device_type, inferred_os) ikilisi olarak çözülebilen sınıflandırma sonucu."""

    def __init__(
        self,
        device_type: str,
        inferred_os: Optional[str] = None,
        model: Optional[str] = None,
        vendor: Optional[str] = None,
    ):
        self.device_type = device_type
        self.inferred_os = inferred_os
        self.model = model
        self.vendor = vendor

    def __iter__(self):
        yield self.device_type
        yield self.inferred_os

    def __getitem__(self, idx: int):
        return (self.device_type, self.inferred_os)[idx]

    def __repr__(self) -> str:
        return f"<ClassificationResult type={self.device_type!r} os={self.inferred_os!r} model={self.model!r}>"


def _extract_network_model_and_vendor(text: str) -> tuple[Optional[str], Optional[str]]:
    low = text.lower()
    vendor = None
    model = None

    if "watchguard" in low:
        vendor = "WatchGuard Technologies"
        model = "WatchGuard Firebox / Server"
    elif "ruijie" in low:
        vendor = "Ruijie Networks"
        model = "Ruijie Switch / Gateway"
    elif "fortigate" in low or "fortinet" in low or "fortios" in low:
        vendor = "Fortinet"
        model = "FortiGate Firewall"
    elif "cisco" in low:
        vendor = "Cisco Systems"
        model = "Cisco Switch / Router"
    elif "mikrotik" in low or "routeros" in low:
        vendor = "MikroTik"
        model = "MikroTik RouterOS"
    elif "ubiquiti" in low or "unifi" in low or "edgeos" in low:
        vendor = "Ubiquiti"
        model = "Ubiquiti UniFi / EdgeDevice"
    elif "aruba" in low or "procurve" in low:
        vendor = "Aruba / HPE"
        model = "Aruba Switch"
    elif "junos" in low or "juniper" in low:
        vendor = "Juniper Networks"
        model = "Juniper Router / Switch"
    elif "pfsense" in low:
        vendor = "pfSense / Netgate"
        model = "pfSense Firewall"
    elif "opnsense" in low:
        vendor = "OPNsense"
        model = "OPNsense Firewall"
    elif "zyxel" in low:
        vendor = "Zyxel"
        model = "Zyxel Switch / Firewall"
    elif "draytek" in low:
        vendor = "DrayTek"
        model = "DrayTek Vigor Router"
    elif "omada" in low or "tp-link" in low:
        vendor = "TP-Link"
        model = "TP-Link Omada Switch / Gateway"
    elif "web_switch" in low or "switch" in low:
        model = "Managed Switch"
    elif "router" in low or "gateway" in low:
        model = "Network Router / Gateway"
    elif "firewall" in low:
        model = "Network Firewall"

    return vendor, model


def classify_device(
    open_ports: list[int],
    port_banners: Optional[dict[str, str]] = None,
    vendor: Optional[str] = None,
    hostname: Optional[str] = None,
    snmp_sys_descr: Optional[str] = None,
    os_name: Optional[str] = None,
    ip_address: Optional[str] = None,
    default_gateways: Optional[list[str]] = None,
    snmp_data: Optional[dict[str, Any]] = None,
    web_fingerprint: Optional[dict[str, Any]] = None,
) -> ClassificationResult:
    """
    Açık portlar, bannerlar, OUI üreticisi, SNMP/OS ve HTTP/SSL parmak izinden
    cihaz tipini kesin olarak sınıflandırır.
    """
    ports = set(open_ports or [])
    banners = {str(k): (v or "").lower() for k, v in (port_banners or {}).items()}
    vendor_l = (vendor or "").lower()
    host_l = (hostname or "").lower()
    sys_descr_l = (snmp_sys_descr or "").lower()
    os_l = (os_name or "").lower()
    gateways = [gw.strip() for gw in (default_gateways or []) if gw]

    # Combined text corpus for keyword scanning
    combined_banner_text = " ".join(banners.values())
    if web_fingerprint:
        for val in web_fingerprint.values():
            if isinstance(val, str):
                combined_banner_text += " " + val.lower()
            elif isinstance(val, dict):
                combined_banner_text += " " + " ".join(str(v).lower() for v in val.values())

    # =========================================================================
    # KURAL 1: Default Gateway Kontrolü (Router / Firewall Kanıtı)
    # =========================================================================
    if ip_address and ip_address in gateways:
        det_v, det_m = _extract_network_model_and_vendor(combined_banner_text or vendor_l or "")
        return ClassificationResult(
            device_type=DEVICE_TYPE_NETWORK,
            inferred_os="Network Gateway OS",
            model=det_m or "Default Gateway Router",
            vendor=det_v or vendor or "Network Gateway",
        )

    # =========================================================================
    # KURAL 2: SNMP OID Analizi (sysDescr, sysObjectID, ipForwarding)
    # =========================================================================
    if sys_descr_l:
        if any(k in sys_descr_l for k in NETWORK_KEYWORDS):
            det_v, det_m = _extract_network_model_and_vendor(sys_descr_l)
            return ClassificationResult(
                device_type=DEVICE_TYPE_NETWORK,
                inferred_os=_extract_network_os(snmp_sys_descr),
                model=det_m,
                vendor=det_v or vendor,
            )

    if snmp_data:
        sys_obj_id = str(snmp_data.get("sysObjectID", "")).lower()
        ip_forwarding = str(snmp_data.get("ipForwarding", "")).strip()
        if any(k in sys_obj_id for k in NETWORK_KEYWORDS):
            det_v, det_m = _extract_network_model_and_vendor(sys_obj_id)
            return ClassificationResult(
                device_type=DEVICE_TYPE_NETWORK,
                inferred_os=_extract_network_os(snmp_sys_descr or sys_obj_id),
                model=det_m,
                vendor=det_v or vendor,
            )
        # ipForwarding == 1 -> Cihaz paket yönlendirme yapıyor (Router / Firewall kanıtı)
        if ip_forwarding in ("1", "forwarding", "enabled") and 135 not in ports and 445 not in ports:
            det_v, det_m = _extract_network_model_and_vendor(combined_banner_text or sys_descr_l)
            return ClassificationResult(
                device_type=DEVICE_TYPE_NETWORK,
                inferred_os=_extract_network_os(snmp_sys_descr) if snmp_sys_descr else "IP Forwarding Router / Firewall",
                model=det_m or "IP Forwarding Router",
                vendor=det_v or vendor,
            )

    # =========================================================================
    # KURAL 3: HTTP/HTTPS Banner ve SSL Sertifika Analizi
    # =========================================================================
    if any(k in combined_banner_text for k in NETWORK_KEYWORDS):
        det_v, det_m = _extract_network_model_and_vendor(combined_banner_text)
        return ClassificationResult(
            device_type=DEVICE_TYPE_NETWORK,
            inferred_os=f"{det_v or 'Network'} OS",
            model=det_m or "Network Device",
            vendor=det_v or vendor,
        )

    # =========================================================================
    # KURAL 4: MAC OUI Üretici Eşleşmesi
    # =========================================================================
    if is_network_oui_vendor(vendor):
        det_v, det_m = _extract_network_model_and_vendor(vendor or "")
        return ClassificationResult(
            device_type=DEVICE_TYPE_NETWORK,
            inferred_os=f"{vendor} Network OS",
            model=det_m or f"{vendor} Network Hardware",
            vendor=vendor,
        )

    # =========================================================================
    # KURAL 5: Kritik Ağ Portları ve İmzalar
    # =========================================================================
    # MikroTik Winbox (Port 8291)
    if 8291 in ports:
        return ClassificationResult(
            device_type=DEVICE_TYPE_NETWORK,
            inferred_os="MikroTik RouterOS",
            model="MikroTik Router / Switch",
            vendor="MikroTik",
        )

    # Port 23 (Telnet) + (80 veya 443 veya 22), Windows RPC/SMB olmaksızın tipik switch
    if 23 in ports and (80 in ports or 443 in ports or 22 in ports) and not (ports & {135, 445, 5985}):
        return ClassificationResult(
            device_type=DEVICE_TYPE_NETWORK,
            inferred_os="Network Switch / Router OS",
            model="Managed Switch / Router",
            vendor=vendor or "Network Device",
        )

    # Hostname ipuçları (sw, gw, fw, rtr, router, firewall)
    if any(k in host_l for k in ("switch", "gw-", "fw-", "router", "firewall", "-sw-", "-sw")):
        return ClassificationResult(
            device_type=DEVICE_TYPE_NETWORK,
            inferred_os="Network OS",
            model="Network Switch / Router",
            vendor=vendor,
        )

    # =========================================================================
    # KURAL 6: Doğrudan Denetimden Gelen Kesin OS Bilgisi (Windows / macOS / Linux)
    # =========================================================================
    if "windows server" in os_l:
        return ClassificationResult("windows_server", os_name)
    if "windows" in os_l:
        return ClassificationResult("windows_pc", os_name)
    if any(k in os_l for k in ("macos", "mac os", "darwin")):
        return ClassificationResult("macos", os_name)
    if any(k in os_l for k in ("ubuntu", "debian", "red hat", "rhel", "centos", "rocky", "alma", "alpine", "suse")):
        return ClassificationResult("linux_server", os_name)
    if "linux" in os_l:
        return ClassificationResult("linux_server", os_name)

    # =========================================================================
    # KURAL 7: Yazıcı Portları (JetDirect 9100, IPP 631, LPD 515) veya Yazıcı OUI
    # =========================================================================
    if 9100 in ports or 515 in ports or (631 in ports and 22 not in ports):
        return ClassificationResult("printer", "Printer Firmware")
    if any(pv in vendor_l for pv in PRINTER_VENDORS) and (80 in ports or 443 in ports or 161 in ports):
        return ClassificationResult("printer", "Printer Firmware")
    if sys_descr_l and any(k in sys_descr_l for k in ("laserjet", "officejet", "ecosys", "kyocera", "xerox", "ricoh", "printer", "mfp", "canon")):
        return ClassificationResult("printer", "Embedded Printer Firmware")

    # =========================================================================
    # KURAL 8: Depolama / NAS
    # =========================================================================
    if any(sv in vendor_l for sv in STORAGE_VENDORS):
        return ClassificationResult("storage", "NAS / Storage OS")
    if sys_descr_l and any(k in sys_descr_l for k in ("synology", "diskstation", "qnap", "nas")):
        return ClassificationResult("storage", "NAS Appliance OS")

    # =========================================================================
    # KURAL 9: Windows İmzaları (RPC 135, SMB 445, WinRM 5985/5986, RDP 3389)
    # =========================================================================
    win_ports = {135, 445, 5985, 5986, 3389}
    if len(ports & win_ports) >= 2 or 135 in ports or 5985 in ports or 5986 in ports:
        is_server_hint = any(k in host_l for k in ("dc", "srv", "sql", "ad", "fs", "app", "win-srv", "server")) or (53 in ports or 389 in ports)
        return ClassificationResult("windows_server" if is_server_hint else "windows_pc", "Microsoft Windows")

    # =========================================================================
    # KURAL 10: Linux / Unix (SSH Port 22)
    # =========================================================================
    ssh_banner = banners.get("22", "")
    if 22 in ports:
        if "cisco" in ssh_banner:
            return ClassificationResult(DEVICE_TYPE_NETWORK, "Cisco IOS", model="Cisco Device", vendor="Cisco Systems")
        if "dropbear" in ssh_banner or "openwrt" in ssh_banner:
            return ClassificationResult(DEVICE_TYPE_NETWORK, "Embedded Linux / OpenWrt", model="OpenWrt Router", vendor=vendor)
        if "ubuntu" in ssh_banner:
            return ClassificationResult("linux_server", "Ubuntu Linux")
        if "debian" in ssh_banner:
            return ClassificationResult("linux_server", "Debian Linux")
        if "raspbian" in ssh_banner or "raspberry" in vendor_l:
            return ClassificationResult("linux_server", "Raspberry Pi OS")
        return ClassificationResult("linux_server", "Linux / Unix")

    if 3389 in ports or 445 in ports:
        return ClassificationResult("windows_pc", "Microsoft Windows")

    return ClassificationResult("unknown", None)


def _extract_network_os(sys_descr: Optional[str]) -> str:
    if not sys_descr:
        return "Network OS"
    first_line = sys_descr.splitlines()[0].strip()
    return first_line[:120]
