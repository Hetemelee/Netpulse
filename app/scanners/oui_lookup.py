import re
from typing import Optional


# Kurumsal ağlarda en sık karşılaşılan OUI (IEEE MA-L) üretici önekleri
OUI_VENDORS: dict[str, str] = {
    # Sanallaştırma & Bulut
    "00:05:69": "VMware, Inc.",
    "00:0C:29": "VMware, Inc.",
    "00:1C:14": "VMware, Inc.",
    "00:50:56": "VMware, Inc.",
    "00:15:5D": "Microsoft Corporation (Hyper-V)",
    "08:00:27": "Oracle VirtualBox",
    "52:54:00": "QEMU / KVM Virtual NIC",
    "00:16:3E": "XenSource / Citrix Hypervisor",
    "00:1C:42": "Parallels, Inc.",
    # Sunucu & PC Üreticileri
    "00:14:22": "Dell Inc.",
    "00:1A:A0": "Dell Inc.",
    "14:FE:B5": "Dell Inc.",
    "18:03:73": "Dell Inc.",
    "24:B6:FD": "Dell Inc.",
    "54:9F:35": "Dell Inc.",
    "D4:BE:D9": "Dell Inc.",
    "F8:BC:12": "Dell Inc.",
    "00:17:A4": "Hewlett Packard Enterprise",
    "00:1E:0B": "Hewlett Packard Enterprise",
    "1C:C1:DE": "Hewlett Packard Enterprise",
    "3C:D9:2B": "Hewlett Packard Enterprise",
    "94:57:A5": "Hewlett Packard Enterprise",
    "EC:B1:D7": "HP Inc.",
    "00:21:5A": "HP Inc.",
    "00:1E:68": "Quanta / Lenovo",
    "00:21:86": "Lenovo",
    "28:D2:44": "Lenovo",
    "54:EE:75": "Lenovo",
    "98:FA:9B": "Lenovo",
    "00:25:90": "Super Micro Computer, Inc.",
    "AC:1F:6B": "Super Micro Computer, Inc.",
    "3C:EC:EF": "Super Micro Computer, Inc.",
    "00:1B:21": "Intel Corporate",
    "3C:FD:FE": "Intel Corporate",
    "A0:36:9F": "Intel Corporate",
    "D8:9E:F3": "Dell / Intel",
    "B4:2E:99": "Giga-Byte Technology Co.,Ltd.",
    "18:31:BF": "ASUSTek Computer Inc.",
    "F0:18:98": "Apple, Inc.",
    "3C:22:FB": "Apple, Inc.",
    "A4:83:E7": "Apple, Inc.",
    # Ağ, Switch, Router, Firewall
    "00:00:0C": "Cisco Systems, Inc.",
    "00:01:42": "Cisco Systems, Inc.",
    "00:01:43": "Cisco Systems, Inc.",
    "00:01:96": "Cisco Systems, Inc.",
    "00:01:97": "Cisco Systems, Inc.",
    "00:01:C7": "Cisco Systems, Inc.",
    "00:01:C9": "Cisco Systems, Inc.",
    "00:02:16": "Cisco Systems, Inc.",
    "00:02:17": "Cisco Systems, Inc.",
    "00:02:4A": "Cisco Systems, Inc.",
    "00:02:4B": "Cisco Systems, Inc.",
    "00:02:7D": "Cisco Systems, Inc.",
    "00:02:7E": "Cisco Systems, Inc.",
    "00:02:B9": "Cisco Systems, Inc.",
    "00:02:BA": "Cisco Systems, Inc.",
    "00:02:FC": "Cisco Systems, Inc.",
    "00:02:FD": "Cisco Systems, Inc.",
    "00:03:31": "Cisco Systems, Inc.",
    "00:03:32": "Cisco Systems, Inc.",
    "00:03:6B": "Cisco Systems, Inc.",
    "00:03:6C": "Cisco Systems, Inc.",
    "00:03:9F": "Cisco Systems, Inc.",
    "00:03:A0": "Cisco Systems, Inc.",
    "00:03:E3": "Cisco Systems, Inc.",
    "00:03:E4": "Cisco Systems, Inc.",
    "00:04:27": "Cisco Systems, Inc.",
    "00:04:28": "Cisco Systems, Inc.",
    "00:04:4D": "Cisco Systems, Inc.",
    "00:04:4E": "Cisco Systems, Inc.",
    "00:04:6D": "Cisco Systems, Inc.",
    "00:04:6E": "Cisco Systems, Inc.",
    "00:04:9A": "Cisco Systems, Inc.",
    "00:04:9B": "Cisco Systems, Inc.",
    "00:04:C0": "Cisco Systems, Inc.",
    "00:04:C1": "Cisco Systems, Inc.",
    "00:04:DD": "Cisco Systems, Inc.",
    "00:04:DE": "Cisco Systems, Inc.",
    "00:1E:13": "Cisco Systems, Inc.",
    "00:26:CB": "Cisco Systems, Inc.",
    "58:AC:78": "Cisco Systems, Inc.",
    "F4:CF:E2": "Cisco Systems, Inc.",
    "C8:9C:1D": "Cisco / Linksys",
    # WatchGuard Technologies
    "00:01:21": "WatchGuard Technologies, Inc.",
    "00:90:7F": "WatchGuard Technologies, Inc.",
    "00:06:84": "WatchGuard Technologies, Inc.",
    # Ruijie Networks (Enterprise Switch & Routers)
    "28:D0:F5": "Ruijie Networks Co., Ltd.",
    "48:81:D4": "Ruijie Networks Co., Ltd.",
    "D4:31:27": "Ruijie Networks Co., Ltd.",
    "10:82:3D": "Ruijie Networks Co., Ltd.",
    "00:1A:A9": "Ruijie Networks Co., Ltd.",
    "70:2E:D9": "Ruijie Networks Co., Ltd.",
    "BC:1A:D5": "Ruijie Networks Co., Ltd.",
    "80:05:88": "Ruijie Networks Co., Ltd.",
    "B4:EF:39": "Ruijie Networks Co., Ltd.",
    "30:0D:43": "Ruijie Networks Co., Ltd.",
    "44:31:92": "Ruijie Networks Co., Ltd.",
    # Fortinet
    "00:09:0F": "Fortinet, Inc.",
    "70:4C:A5": "Fortinet, Inc.",
    "90:6C:AC": "Fortinet, Inc.",
    "E8:1C:BA": "Fortinet, Inc.",
    "08:5B:0E": "Fortinet, Inc.",
    "00:61:55": "Fortinet, Inc.",
    "04:D5:90": "Fortinet, Inc.",
    "00:18:4D": "Fortinet, Inc.",
    # Palo Alto Networks
    "00:1B:17": "Palo Alto Networks",
    "B4:0C:25": "Palo Alto Networks",
    "08:30:6B": "Palo Alto Networks",
    "08:66:1F": "Palo Alto Networks",
    "D4:F4:BE": "Palo Alto Networks",
    # Aruba / HPE ProCurve
    "00:1A:1E": "Aruba, a Hewlett Packard Enterprise Co.",
    "24:DE:C6": "Aruba, a Hewlett Packard Enterprise Co.",
    "9C:1C:12": "Aruba, a Hewlett Packard Enterprise Co.",
    "00:0B:86": "Aruba, a Hewlett Packard Enterprise Co.",
    "00:14:38": "Aruba, a Hewlett Packard Enterprise Co.",
    "00:1F:28": "Aruba, a Hewlett Packard Enterprise Co.",
    "20:4C:03": "Aruba, a Hewlett Packard Enterprise Co.",
    "88:E0:F3": "Aruba, a Hewlett Packard Enterprise Co.",
    "B4:5D:50": "Aruba, a Hewlett Packard Enterprise Co.",
    "70:10:5C": "Aruba, a Hewlett Packard Enterprise Co.",
    # Ubiquiti
    "18:E8:29": "Ubiquiti Inc.",
    "24:5A:4C": "Ubiquiti Inc.",
    "74:83:C2": "Ubiquiti Inc.",
    "F0:9F:C2": "Ubiquiti Inc.",
    "B4:FB:E4": "Ubiquiti Inc.",
    "68:D7:9A": "Ubiquiti Inc.",
    "DC:9F:DB": "Ubiquiti Inc.",
    "78:45:58": "Ubiquiti Inc.",
    "00:27:22": "Ubiquiti Inc.",
    "04:18:D6": "Ubiquiti Inc.",
    "80:2A:A8": "Ubiquiti Inc.",
    "AC:8B:A9": "Ubiquiti Inc.",
    # MikroTik
    "48:A9:8A": "MikroTik (Routerboard.com)",
    "64:D1:54": "MikroTik (Routerboard.com)",
    "D4:CA:6D": "MikroTik (Routerboard.com)",
    "00:0C:42": "MikroTik (Routerboard.com)",
    "2C:C8:1B": "MikroTik (Routerboard.com)",
    "78:9A:18": "MikroTik (Routerboard.com)",
    "B8:69:F4": "MikroTik (Routerboard.com)",
    "CC:2D:E0": "MikroTik (Routerboard.com)",
    "E4:8D:8C": "MikroTik (Routerboard.com)",
    "18:FD:74": "MikroTik (Routerboard.com)",
    # Juniper Networks
    "00:05:85": "Juniper Networks",
    "2C:21:72": "Juniper Networks",
    "84:18:88": "Juniper Networks",
    "F4:A7:39": "Juniper Networks",
    "00:10:DB": "Juniper Networks",
    "00:12:1E": "Juniper Networks",
    "00:14:F6": "Juniper Networks",
    "00:17:CB": "Juniper Networks",
    "00:19:E2": "Juniper Networks",
    "00:1D:B5": "Juniper Networks",
    "00:21:59": "Juniper Networks",
    "00:26:88": "Juniper Networks",
    # TP-Link Enterprise & Omada
    "00:31:92": "TP-Link Corporation Limited",
    "14:EB:B6": "TP-Link Corporation Limited",
    "50:C7:BF": "TP-Link Corporation Limited",
    "70:4F:57": "TP-Link Corporation Limited",
    "E4:C3:2A": "TP-Link Corporation Limited",
    "AC:84:C6": "TP-Link Corporation Limited",
    "B0:4E:26": "TP-Link Corporation Limited",
    "C0:06:C3": "TP-Link Corporation Limited",
    "00:25:86": "TP-Link Corporation Limited",
    # Zyxel Communications
    "00:13:49": "Zyxel Communications Corp.",
    "00:19:CB": "Zyxel Communications Corp.",
    "40:4A:03": "Zyxel Communications Corp.",
    "5C:E2:8C": "Zyxel Communications Corp.",
    "AC:64:17": "Zyxel Communications Corp.",
    "CC:5D:4E": "Zyxel Communications Corp.",
    "00:02:CF": "Zyxel Communications Corp.",
    "00:A0:C5": "Zyxel Communications Corp.",
    "10:7B:44": "Zyxel Communications Corp.",
    "BC:F6:85": "Zyxel Communications Corp.",
    # Huawei Enterprise
    "00:18:82": "Huawei Technologies Co., Ltd.",
    "00:1E:10": "Huawei Technologies Co., Ltd.",
    "00:25:9E": "Huawei Technologies Co., Ltd.",
    "20:0B:C7": "Huawei Technologies Co., Ltd.",
    "48:46:FB": "Huawei Technologies Co., Ltd.",
    "70:54:F5": "Huawei Technologies Co., Ltd.",
    "00:E0:FC": "Huawei Technologies Co., Ltd.",
    "04:25:4C": "Huawei Technologies Co., Ltd.",
    "04:F9:38": "Huawei Technologies Co., Ltd.",
    "0C:37:DC": "Huawei Technologies Co., Ltd.",
    "24:DB:AC": "Huawei Technologies Co., Ltd.",
    # DrayTek
    "00:1D:AA": "DrayTek Corp.",
    "00:50:7F": "DrayTek Corp.",
    "14:49:BC": "DrayTek Corp.",
    # SonicWALL & Sophos
    "00:17:C5": "SonicWALL",
    "00:06:B1": "SonicWALL",
    "00:40:10": "SonicWALL",
    "18:B1:69": "SonicWALL",
    "2C:B8:ED": "SonicWALL",
    "00:90:0B": "Sophos / Cyberoam",
    "00:1A:8C": "Sophos / Cyberoam",
    "7C:5A:1C": "Sophos / Cyberoam",
    # H3C & D-Link & Netgear
    "00:0F:E2": "Hangzhou H3C Technologies",
    "38:22:D6": "Hangzhou H3C Technologies",
    "80:F6:2E": "Hangzhou H3C Technologies",
    "00:05:5D": "D-Link Corporation",
    "00:0D:88": "D-Link Corporation",
    "00:15:E9": "D-Link Corporation",
    "00:17:9A": "D-Link Corporation",
    "00:19:5B": "D-Link Corporation",
    "00:09:5B": "Netgear",
    "00:0F:B5": "Netgear",
    "00:14:6C": "Netgear",
    "00:1B:2F": "Netgear",
    "00:1E:2A": "Netgear",
    # Xiaomi (Gateway / Router)
    "5C:02:14": "Xiaomi Communications Co Ltd",
    "64:90:C1": "Xiaomi Communications Co Ltd",
    "78:11:DC": "Xiaomi Communications Co Ltd",
    # Depolama & NAS
    "00:11:32": "Synology Incorporated",
    "90:09:D0": "Synology Incorporated",
    "24:5E:BE": "QNAP Systems, Inc.",
    "00:08:9B": "QNAP Systems, Inc.",
    # Yazıcı & MFP
    "00:17:C8": "KYOCERA Document Solutions",
    "00:00:48": "Seiko Epson Corporation",
    "00:1E:8F": "Canon Inc.",
    "88:87:17": "Canon Inc.",
    "00:80:77": "Brother Industries, Ltd.",
    "30:05:5C": "Brother Industries, Ltd.",
    "00:00:74": "Ricoh Company, Ltd.",
    "00:00:AA": "Xerox Corporation",
    "9C:93:4E": "Xerox Corporation",
    # Gömülü / IoT / SBC
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Trading Ltd",
    "D8:3A:DD": "Raspberry Pi Trading Ltd",
    "E4:5F:01": "Raspberry Pi Trading Ltd",
}


def normalize_mac(mac: Optional[str]) -> Optional[str]:
    """MAC adresini standart AA:BB:CC:DD:EE:FF biçimine dönüştürür."""
    if not mac:
        return None
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
    if len(cleaned) != 12 or cleaned == "000000000000" or cleaned == "FFFFFFFFFFFF":
        return None
    return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))


def lookup_vendor(mac: Optional[str]) -> Optional[str]:
    """MAC adresinin ilk 3 oktetine (OUI) göre donanım üreticisini döner."""
    normalized = normalize_mac(mac)
    if not normalized:
        return None
    oui = normalized[:8]
    if oui in OUI_VENDORS:
        return OUI_VENDORS[oui]

    # Yerel yönetilen (Locally Administered) MAC adresi kontrolü (2. bit = 1)
    first_octet = int(normalized[:2], 16)
    if first_octet & 0x02:
        return "Locally Administered / Virtual"
    return None


NETWORK_OUI_KEYWORDS = (
    "cisco",
    "fortinet",
    "watchguard",
    "ruijie",
    "mikrotik",
    "ubiquiti",
    "aruba",
    "procurve",
    "juniper",
    "tp-link",
    "omada",
    "zyxel",
    "huawei",
    "draytek",
    "palo alto",
    "sonicwall",
    "sophos",
    "h3c",
    "d-link",
    "netgear",
)


def is_network_oui_vendor(vendor: Optional[str]) -> bool:
    """Belirtilen donanım üreticisinin switch, router veya firewall üreticisi olup olmadığını test eder."""
    if not vendor:
        return False
    v_low = vendor.lower()
    return any(k in v_low for k in NETWORK_OUI_KEYWORDS)


