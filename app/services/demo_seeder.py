from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session

from app.models.active_directory import ADDomainConfig, ADOrganizationalUnit, ScanQueueItem
from app.models.asset import Asset, DiscoveryAlert, InstalledSoftware, NetworkInterface
from app.models.credential import Credential
from app.models.sam import SoftwareCatalog, SoftwareLicense
from app.models.scan_job import ScanJob, ScanLog
from app.models.snapshot import AssetChangeLog, AssetSnapshot
from app.scanners.windows_auditor import mask_product_key
from app.services.crypto import get_crypto_service
from app.services.sam_service import get_sam_service
from app.services.snapshot_diff_service import get_snapshot_diff_engine


def seed_demo_environment(db: Session) -> dict:
    """
    Canlı bir kurumsal ağa erişim olmadan arayüzü ve tüm kurumsal modülleri test etmek için
    gerçekçi VLAN/LAN varlıkları, derin WinRM/SSH/SNMP donanım telemetrisi, Active Directory OU ağacı,
    Snapshot & Change Log fark geçmişi ve SAM lisans uyumluluk verileri oluşturur.
    """
    now = datetime.now(timezone.utc)
    crypto = get_crypto_service()
    sam = get_sam_service()
    diff_engine = get_snapshot_diff_engine()

    # 1. Örnek kimlik bilgileri (Fernet ile şifrelenmiş)
    demo_creds = [
        {
            "name": "Corp Active Directory Admin (WinRM)",
            "protocol": "winrm",
            "description": "Windows Domain Controller ve kurumsal sunucular için NTLM/WinRM hesabı",
            "ip_scope_cidr": "10.10.20.0/24",
            "username": "svc_lanscan",
            "domain": "CORP",
            "port": 5985,
            "auth_type": "ntlm",
            "secret_encrypted": crypto.encrypt("Demo-WinRM-Pass!2026"),
            "priority": 10,
        },
        {
            "name": "Linux Prod SSH Key",
            "protocol": "ssh",
            "description": "Linux uygulama ve veritabanı sunucuları için Ed25519 SSH anahtarı",
            "ip_scope_cidr": "10.10.30.0/24",
            "username": "itam_audit",
            "port": 22,
            "auth_type": "ssh_key",
            "secret_encrypted": crypto.encrypt("Demo-Linux-Fallback"),
            "priority": 20,
        },
        {
            "name": "Core Network SNMP v2c",
            "protocol": "snmp_v2c",
            "description": "Switch, Firewall ve yazıcılar için salt-okunur SNMP community",
            "ip_scope_cidr": "10.10.10.0/24",
            "port": 161,
            "auth_type": "community",
            "secret_encrypted": crypto.encrypt("public-ro-corp"),
            "priority": 30,
        },
    ]
    for c in demo_creds:
        if not db.query(Credential).filter(Credential.name == c["name"]).first():
            db.add(Credential(**c))

    # 2. Active Directory Domain & Hiyerarşik OU Ağacı
    ad_domain = db.query(ADDomainConfig).filter(ADDomainConfig.domain_fqdn == "corp.local").first()
    if not ad_domain:
        ad_domain = ADDomainConfig(
            name="Piramit Kurumsal Active Directory",
            domain_fqdn="corp.local",
            dc_host="10.10.20.10",
            port=389,
            use_ssl=False,
            base_dn="DC=corp,DC=local",
            bind_username="CORP\\svc_ldap_reader",
            bind_password_encrypted=crypto.encrypt("Corp-LDAP-Demo!2026"),
            auto_enqueue_scans=True,
            is_active=True,
            last_sync_at=now - timedelta(minutes=18),
            last_sync_status="success",
            last_sync_summary="4 aktif AD bilgisayarı senkronize edildi, 4 OU düğümü güncellendi.",
        )
        db.add(ad_domain)
        db.flush()

    def _ensure_ou(name: str, dn: str, canonical: str, depth: int, parent: ADOrganizationalUnit | None = None):
        existing_ou = db.query(ADOrganizationalUnit).filter(ADOrganizationalUnit.distinguished_name == dn).first()
        if existing_ou:
            return existing_ou
        ou = ADOrganizationalUnit(
            domain_id=ad_domain.id,
            parent_id=parent.id if parent else None,
            name=name,
            distinguished_name=dn,
            canonical_path=canonical,
            depth=depth,
            asset_count=0,
        )
        db.add(ou)
        db.flush()
        return ou

    ou_dc = _ensure_ou("Domain Controllers", "OU=Domain Controllers,DC=corp,DC=local", "corp.local/Domain Controllers", 0)
    ou_corp = _ensure_ou("Merkez", "OU=Merkez,DC=corp,DC=local", "corp.local/Merkez", 0)
    ou_fin = _ensure_ou("Finans", "OU=Finans,OU=Merkez,DC=corp,DC=local", "corp.local/Merkez/Finans", 1, parent=ou_corp)
    ou_hr = _ensure_ou("Insan Kaynaklari", "OU=Insan Kaynaklari,OU=Merkez,DC=corp,DC=local", "corp.local/Merkez/Insan Kaynaklari", 1, parent=ou_corp)
    ou_srv = _ensure_ou("Linux Sunucular", "OU=Linux Sunucular,OU=Merkez,DC=corp,DC=local", "corp.local/Merkez/Linux Sunucular", 1, parent=ou_corp)

    dc_key = "NJ4R7-8X2MP-K9QTV-B3WYL-77H9P"
    fin_key = "VK7JG-NPHTM-C97JM-9MPGT-3V66T"
    ik_key = "W269N-WFGWX-YVC9B-4J6C9-T83GX"

    # 3. Demo Varlıklar (Derin Donanım + Lisans + Güvenlik + AD + Yazıcı telemetrisi)
    demo_assets = [
        {
            "ip_address": "10.10.20.10",
            "hostname": "CORP-DC01",
            "fqdn": "CORP-DC01.corp.local",
            "mac_address": "00:50:56:8A:11:01",
            "vendor": "VMware, Inc.",
            "device_type": "windows_server",
            "os_name": "Microsoft Windows Server 2022 Standard",
            "os_version": "10.0.20348 (Build 20348)",
            "os_arch": "64-bit",
            "manufacturer": "VMware, Inc.",
            "model": "VMware20,1",
            "serial_number": "VMware-42 1a 9b 77 12 c4",
            "bios_serial": "VMware-42 1a 9b 77 12 c4",
            "motherboard_serial": "MB-INTEL440BX-001",
            "cpu_model": "Intel(R) Xeon(R) Gold 6338 CPU @ 2.00GHz",
            "cpu_cores": 8,
            "ram_bytes": 32 * 1024 ** 3,
            "ram_slots": [
                {"slot": "DIMM 0", "manufacturer": "VMware Virtual", "part_number": "VMMEM-16G", "capacity_bytes": 16 * 1024**3, "speed_mhz": 3200, "form_factor": "DIMM"},
                {"slot": "DIMM 1", "manufacturer": "VMware Virtual", "part_number": "VMMEM-16G", "capacity_bytes": 16 * 1024**3, "speed_mhz": 3200, "form_factor": "DIMM"},
            ],
            "gpu_info": [{"name": "VMware SVGA 3D", "driver_version": "8.17.2.14", "vram_mb": 128}],
            "windows_product_key_encrypted": crypto.encrypt(dc_key),
            "windows_product_key_masked": mask_product_key(dc_key),
            "os_license_status": "Licensed",
            "logged_in_user": "CORP\\administrator",
            "local_admins": [
                {"name": "CORP\\Domain Admins", "object_class": "Group", "principal_source": "ActiveDirectory"},
                {"name": "CORP-DC01\\Administrator", "object_class": "User", "principal_source": "Local"},
                {"name": "CORP\\svc_lanscan", "object_class": "User", "principal_source": "ActiveDirectory"},
            ],
            "antivirus_status": {
                "products": [{"name": "Microsoft Defender Antivirus", "enabled": True, "up_to_date": True}],
                "defender_enabled": True,
                "realtime_protection": True,
                "signature_up_to_date": True,
                "status": "Active",
            },
            "ad_domain_id": ad_domain.id,
            "ad_ou_id": ou_dc.id,
            "ad_distinguished_name": "CN=CORP-DC01,OU=Domain Controllers,DC=corp,DC=local",
            "ad_last_logon": now - timedelta(minutes=25),
            "uptime_seconds": 3842100,
            "status": "online",
            "latency_ms": 1.4,
            "open_ports": [53, 88, 135, 389, 445, 3389, 5985],
            "audit_method": "winrm",
            "last_audit_status": "success",
            "last_audited_at": now - timedelta(minutes=12),
            "disks": [
                {"device": "C:", "label": "System", "filesystem": "NTFS", "size_bytes": 120 * 1024**3, "free_bytes": 46 * 1024**3, "used_pct": 61.7, "media_type": "NVMe SSD", "health_status": "Healthy"},
                {"device": "D:", "label": "SYSVOL_Logs", "filesystem": "NTFS", "size_bytes": 250 * 1024**3, "free_bytes": 182 * 1024**3, "used_pct": 27.2, "media_type": "SSD", "health_status": "Healthy"},
            ],
            "local_users": [
                {"name": "Administrator", "disabled": False, "lockout": False, "description": "Built-in account"},
                {"name": "svc_lanscan", "disabled": False, "lockout": False, "description": "Agentless Audit Service"},
            ],
            "services": [
                {"name": "NTDS", "display_name": "Active Directory Domain Services", "state": "Running", "start_mode": "Auto"},
                {"name": "DNS", "display_name": "DNS Server", "state": "Running", "start_mode": "Auto"},
                {"name": "WinRM", "display_name": "Windows Remote Management (WS-Management)", "state": "Running", "start_mode": "Auto"},
            ],
            "interfaces": [
                {"name": "Ethernet0", "description": "vmxnet3 Ethernet Adapter", "mac_address": "00:50:56:8A:11:01", "ip_address": "10.10.20.10", "subnet_mask": "255.255.255.0", "gateway": "10.10.20.1", "speed_mbps": 10000, "oper_status": "up", "is_dhcp": False, "dns_servers": ["127.0.0.1", "10.10.20.11"]},
            ],
            "software": [
                {"name": "Microsoft Edge", "version": "130.0.2849.68", "publisher": "Microsoft Corporation", "source": "win_registry_64"},
                {"name": "Microsoft Visual C++ 2015-2022 Redistributable (x64)", "version": "14.40.33810", "publisher": "Microsoft Corporation", "source": "win_registry_64"},
                {"name": "CrowdStrike Falcon Sensor", "version": "7.18.18804.0", "publisher": "CrowdStrike, Inc.", "source": "win_registry_64"},
                {"name": "VMware Tools", "version": "12.4.5.24212", "publisher": "VMware, Inc.", "source": "win_registry_64"},
            ],
        },
        {
            "ip_address": "10.10.20.45",
            "hostname": "FIN-WS-045",
            "fqdn": "FIN-WS-045.corp.local",
            "mac_address": "D4:BE:D9:44:21:9E",
            "vendor": "Dell Inc.",
            "device_type": "windows_pc",
            "os_name": "Microsoft Windows 11 Pro",
            "os_version": "10.0.26100 (24H2)",
            "os_arch": "64-bit",
            "manufacturer": "Dell Inc.",
            "model": "OptiPlex 7010 Plus",
            "serial_number": "8K4N2Y3",
            "bios_serial": "DELL-8K4N2Y3-BIOS",
            "motherboard_serial": "CN-0X912P-7010",
            "cpu_model": "13th Gen Intel(R) Core(TM) i7-13700",
            "cpu_cores": 16,
            "ram_bytes": 8 * 1024 ** 3,
            "ram_slots": [
                {"slot": "DIMM A1", "manufacturer": "SK Hynix", "part_number": "HMCG66MEBUA081N", "capacity_bytes": 8 * 1024**3, "speed_mhz": 4800, "form_factor": "DIMM"},
            ],
            "gpu_info": [{"name": "Intel(R) UHD Graphics 770", "driver_version": "31.0.101.5333", "vram_mb": 2048}],
            "windows_product_key_encrypted": crypto.encrypt(fin_key),
            "windows_product_key_masked": mask_product_key(fin_key),
            "os_license_status": "Licensed",
            "logged_in_user": "CORP\\ayse.yilmaz",
            "local_admins": [
                {"name": "CORP\\Domain Admins", "object_class": "Group", "principal_source": "ActiveDirectory"},
                {"name": "FIN-WS-045\\ayse.yilmaz", "object_class": "User", "principal_source": "Local"},
            ],
            "antivirus_status": {
                "products": [{"name": "Windows Defender", "enabled": True, "up_to_date": True}],
                "defender_enabled": True,
                "realtime_protection": True,
                "signature_up_to_date": True,
                "status": "Active",
            },
            "ad_domain_id": ad_domain.id,
            "ad_ou_id": ou_fin.id,
            "ad_distinguished_name": "CN=FIN-WS-045,OU=Finans,OU=Merkez,DC=corp,DC=local",
            "ad_last_logon": now - timedelta(minutes=14),
            "uptime_seconds": 172400,
            "status": "online",
            "latency_ms": 2.1,
            "open_ports": [135, 445, 5985],
            "audit_method": "winrm",
            "last_audit_status": "success",
            "last_audited_at": now - timedelta(minutes=10),
            "disks": [
                {"device": "C:", "label": "Windows", "filesystem": "NTFS", "size_bytes": 512 * 1024**3, "free_bytes": 198 * 1024**3, "used_pct": 61.3, "media_type": "NVMe SSD", "health_status": "Healthy"},
            ],
            "local_users": [
                {"name": "Administrator", "disabled": True, "lockout": False, "description": "Built-in account"},
                {"name": "ayse.yilmaz", "disabled": False, "lockout": False, "description": "Finans Uzmanı"},
            ],
            "services": [
                {"name": "WinRM", "display_name": "Windows Remote Management", "state": "Running", "start_mode": "Auto"},
                {"name": "W32Time", "display_name": "Windows Time", "state": "Running", "start_mode": "Auto"},
            ],
            "interfaces": [
                {"name": "Intel(R) Ethernet I219-LM", "mac_address": "D4:BE:D9:44:21:9E", "ip_address": "10.10.20.45", "subnet_mask": "255.255.255.0", "gateway": "10.10.20.1", "speed_mbps": 1000, "oper_status": "up", "is_dhcp": True, "dns_servers": ["10.10.20.10"]},
            ],
            "software": [
                {"name": "Microsoft 365 Apps for enterprise - tr-tr", "version": "16.0.18025.20160", "publisher": "Microsoft Corporation", "source": "win_registry_64"},
                {"name": "SAP GUI for Windows 8.00", "version": "8000.1.6.1160", "publisher": "SAP SE", "source": "win_registry_32"},
                {"name": "7-Zip 24.08 (x64)", "version": "24.08", "publisher": "Igor Pavlov", "source": "win_registry_64"},
                {"name": "Google Chrome", "version": "131.0.6778.86", "publisher": "Google LLC", "source": "win_registry_64"},
                {"name": "AnyDesk", "version": "8.0.10", "publisher": "AnyDesk Software GmbH", "source": "win_registry_32"},
                {"name": "uTorrent Web", "version": "1.2.8.4910", "publisher": "BitTorrent Inc.", "source": "win_registry_32"},
            ],
        },
        {
            "ip_address": "10.10.20.62",
            "hostname": "IK-NB-062",
            "fqdn": "IK-NB-062.corp.local",
            "mac_address": "F8:B5:4D:92:10:33",
            "vendor": "Lenovo",
            "device_type": "windows_pc",
            "os_name": "Microsoft Windows 11 Pro",
            "os_version": "10.0.26100 (24H2)",
            "os_arch": "64-bit",
            "manufacturer": "LENOVO",
            "model": "ThinkPad T14 Gen 4",
            "serial_number": "PF4R9812",
            "bios_serial": "PF4R9812",
            "motherboard_serial": "LNV-T14G4-9812",
            "cpu_model": "13th Gen Intel(R) Core(TM) i5-1345U",
            "cpu_cores": 12,
            "ram_bytes": 16 * 1024 ** 3,
            "ram_slots": [
                {"slot": "Onboard", "manufacturer": "Micron", "part_number": "MT62F1G32D4DR", "capacity_bytes": 16 * 1024**3, "speed_mhz": 5200, "form_factor": "Row of chips"},
            ],
            "gpu_info": [{"name": "Intel(R) Iris(R) Xe Graphics", "driver_version": "31.0.101.5186", "vram_mb": 2048}],
            "windows_product_key_encrypted": crypto.encrypt(ik_key),
            "windows_product_key_masked": mask_product_key(ik_key),
            "os_license_status": "Licensed",
            "logged_in_user": "CORP\\mehmet.kaya",
            "local_admins": [{"name": "CORP\\Domain Admins", "object_class": "Group", "principal_source": "ActiveDirectory"}],
            "antivirus_status": {
                "products": [
                    {"name": "CrowdStrike Windows Sensor", "enabled": True, "up_to_date": True},
                    {"name": "Windows Defender", "enabled": True, "up_to_date": True},
                ],
                "defender_enabled": True,
                "realtime_protection": True,
                "signature_up_to_date": True,
                "status": "Active",
            },
            "ad_domain_id": ad_domain.id,
            "ad_ou_id": ou_hr.id,
            "ad_distinguished_name": "CN=IK-NB-062,OU=Insan Kaynaklari,OU=Merkez,DC=corp,DC=local",
            "ad_last_logon": now - timedelta(minutes=8),
            "uptime_seconds": 86120,
            "status": "online",
            "latency_ms": 3.4,
            "open_ports": [135, 445],
            "audit_method": "wmi_rpc",
            "last_audit_status": "success",
            "last_audited_at": now - timedelta(minutes=9),
            "disks": [
                {"device": "C:", "label": "OS", "filesystem": "NTFS", "size_bytes": 512 * 1024**3, "free_bytes": 310 * 1024**3, "used_pct": 39.5, "media_type": "NVMe SSD", "health_status": "Healthy"},
            ],
            "local_users": [
                {"name": "Administrator", "disabled": True, "lockout": False, "description": "Built-in account"},
            ],
            "services": [
                {"name": "CSFalconService", "display_name": "CrowdStrike Falcon Sensor Service", "state": "Running", "start_mode": "Auto"},
            ],
            "interfaces": [
                {"name": "Wi-Fi", "mac_address": "F8:B5:4D:92:10:33", "ip_address": "10.10.20.62", "subnet_mask": "255.255.255.0", "gateway": "10.10.20.1", "speed_mbps": 1200, "oper_status": "up", "is_dhcp": True, "dns_servers": ["10.10.20.10"]},
            ],
            "software": [
                {"name": "Microsoft 365 Apps for enterprise - tr-tr", "version": "16.0.18025.20160", "publisher": "Microsoft Corporation", "source": "win_registry_64"},
                {"name": "CrowdStrike Falcon Sensor", "version": "7.18.18804.0", "publisher": "CrowdStrike, Inc.", "source": "win_registry_64"},
                {"name": "Microsoft Edge", "version": "130.0.2849.68", "publisher": "Microsoft Corporation", "source": "win_registry_64"},
                {"name": "7-Zip 24.08 (x64)", "version": "24.08", "publisher": "Igor Pavlov", "source": "win_registry_64"},
            ],
        },
        {
            "ip_address": "10.10.30.21",
            "hostname": "erp-app-01",
            "fqdn": "erp-app-01.corp.local",
            "mac_address": "3C:D9:2B:71:09:C4",
            "vendor": "Hewlett Packard Enterprise",
            "device_type": "linux_server",
            "os_name": "Ubuntu 24.04.1 LTS",
            "os_version": "6.8.0-48-generic",
            "os_arch": "x86_64",
            "manufacturer": "HPE",
            "model": "ProLiant DL380 Gen11",
            "serial_number": "CZ240901AB",
            "bios_serial": "HPE-CZ240901AB",
            "motherboard_serial": "P52110-B21",
            "cpu_model": "AMD EPYC 9354P 32-Core Processor",
            "cpu_cores": 32,
            "ram_bytes": 128 * 1024 ** 3,
            "ram_slots": [
                {"slot": "PROC1 DIMM 1", "manufacturer": "HPE", "part_number": "P43328-B21", "capacity_bytes": 64 * 1024**3, "speed_mhz": 4800, "form_factor": "DIMM"},
                {"slot": "PROC1 DIMM 2", "manufacturer": "HPE", "part_number": "P43328-B21", "capacity_bytes": 64 * 1024**3, "speed_mhz": 4800, "form_factor": "DIMM"},
            ],
            "gpu_info": [{"name": "Matrox Electronics Systems Ltd. MGA G200eH3"}],
            "logged_in_user": "itam_audit",
            "local_admins": [
                {"name": "root", "object_class": "GroupMember", "principal_source": "sudo"},
                {"name": "itam_audit", "object_class": "GroupMember", "principal_source": "sudo"},
            ],
            "ad_domain_id": ad_domain.id,
            "ad_ou_id": ou_srv.id,
            "ad_distinguished_name": "CN=erp-app-01,OU=Linux Sunucular,OU=Merkez,DC=corp,DC=local",
            "uptime_seconds": 8912300,
            "status": "online",
            "latency_ms": 0.9,
            "open_ports": [22, 80, 443, 5432],
            "port_banners": {"22": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", "443": "nginx/1.24.0"},
            "audit_method": "ssh",
            "last_audit_status": "success",
            "last_audited_at": now - timedelta(minutes=8),
            "disks": [
                {"device": "/", "label": "/dev/mapper/ubuntu--vg-root", "filesystem": "ext4", "size_bytes": 200 * 1024**3, "free_bytes": 120 * 1024**3, "used_pct": 40.0, "media_type": "SSD", "health_status": "Healthy"},
                {"device": "/var/lib/postgresql", "label": "/dev/nvme1n1p1", "filesystem": "xfs", "size_bytes": 2000 * 1024**3, "free_bytes": 680 * 1024**3, "used_pct": 66.0, "media_type": "NVMe SSD", "health_status": "Healthy"},
            ],
            "local_users": [
                {"name": "root", "disabled": False, "description": "UID 0"},
                {"name": "itam_audit", "disabled": False, "description": "UID 1001"},
                {"name": "postgres", "disabled": True, "description": "UID 115"},
            ],
            "services": [
                {"name": "postgresql@16-main.service", "display_name": "PostgreSQL Cluster 16-main", "state": "Running", "start_mode": "systemd"},
                {"name": "nginx.service", "display_name": "A high performance web server", "state": "Running", "start_mode": "systemd"},
                {"name": "docker.service", "display_name": "Docker Application Container Engine", "state": "Running", "start_mode": "systemd"},
            ],
            "interfaces": [
                {"name": "ens3f0", "mac_address": "3C:D9:2B:71:09:C4", "ip_address": "10.10.30.21", "subnet_mask": "255.255.255.0", "speed_mbps": 25000, "oper_status": "up", "admin_status": "up"},
            ],
            "software": [
                {"name": "postgresql-16", "version": "16.4-1.pgdg24.04", "publisher": "PostgreSQL Global Development Group", "source": "dpkg"},
                {"name": "nginx", "version": "1.24.0-2ubuntu7.1", "publisher": "Ubuntu Developers", "source": "dpkg"},
                {"name": "docker-ce", "version": "5:27.3.1-1~ubuntu.24.04", "publisher": "Docker Inc.", "source": "dpkg"},
                {"name": "openssl", "version": "3.0.13-0ubuntu3.4", "publisher": "Ubuntu Developers", "source": "dpkg"},
            ],
        },
        {
            "ip_address": "10.10.10.2",
            "hostname": "CORE-SW-01",
            "fqdn": "CORE-SW-01.corp.local",
            "mac_address": "58:AC:78:12:44:00",
            "vendor": "Cisco Systems, Inc.",
            "device_type": "network_device",
            "os_name": "Cisco IOS XE 17.9.4a",
            "os_version": "17.9.4a",
            "manufacturer": "Cisco Systems",
            "model": "Catalyst 9300-48P",
            "serial_number": "FCW2419G0AB",
            "uptime_seconds": 15220800,
            "status": "online",
            "latency_ms": 0.6,
            "open_ports": [22, 161, 443],
            "audit_method": "snmp_v2c",
            "last_audit_status": "success",
            "last_audited_at": now - timedelta(minutes=7),
            "printer_info": {
                "mac_table_count": 4,
                "mac_table_sample": [
                    {"mac_address": "00:50:56:8A:11:01", "bridge_port": "1"},
                    {"mac_address": "D4:BE:D9:44:21:9E", "bridge_port": "24"},
                    {"mac_address": "3C:D9:2B:71:09:C4", "bridge_port": "49"},
                    {"mac_address": "00:17:C8:55:A9:12", "bridge_port": "12"},
                ],
            },
            "interfaces": [
                {"name": "GigabitEthernet1/0/1", "description": "Uplink to Firewall", "mac_address": "58:AC:78:12:44:01", "ip_address": "10.10.10.2", "speed_mbps": 1000, "admin_status": "up", "oper_status": "up"},
                {"name": "TenGigabitEthernet1/1/1", "description": "Server Room Trunk", "mac_address": "58:AC:78:12:44:31", "speed_mbps": 10000, "admin_status": "up", "oper_status": "up"},
                {"name": "GigabitEthernet1/0/24", "description": "Access VLAN 20", "mac_address": "58:AC:78:12:44:18", "speed_mbps": 1000, "admin_status": "up", "oper_status": "down"},
            ],
            "software": [],
        },
        {
            "ip_address": "10.10.10.1",
            "hostname": "EDGE-FW-01",
            "fqdn": "EDGE-FW-01.corp.local",
            "mac_address": "00:09:0F:E2:10:01",
            "vendor": "Fortinet, Inc.",
            "device_type": "network_device",
            "os_name": "FortiOS v7.4.5",
            "os_version": "7.4.5",
            "manufacturer": "Fortinet",
            "model": "FortiGate-200F",
            "serial_number": "FG200FT923901122",
            "uptime_seconds": 9411200,
            "status": "online",
            "latency_ms": 0.4,
            "open_ports": [22, 161, 443],
            "audit_method": "snmp_v3",
            "last_audit_status": "success",
            "last_audited_at": now - timedelta(minutes=7),
            "interfaces": [
                {"name": "wan1", "description": "Metro Ethernet ISP", "mac_address": "00:09:0F:E2:10:01", "speed_mbps": 1000, "admin_status": "up", "oper_status": "up"},
                {"name": "internal1", "description": "LAN Core Trunk", "mac_address": "00:09:0F:E2:10:02", "ip_address": "10.10.10.1", "subnet_mask": "255.255.255.0", "speed_mbps": 10000, "admin_status": "up", "oper_status": "up"},
            ],
            "software": [],
        },
        {
            "ip_address": "10.10.20.210",
            "hostname": "PRN-MUHASEBE-01",
            "mac_address": "00:17:C8:55:A9:12",
            "vendor": "KYOCERA Document Solutions",
            "device_type": "printer",
            "os_name": "KYOCERA TASKalfa 3554ci",
            "os_version": "2XD_S000.004.221",
            "manufacturer": "KYOCERA",
            "model": "TASKalfa 3554ci",
            "serial_number": "RVL3902188",
            "uptime_seconds": 612400,
            "status": "online",
            "latency_ms": 3.8,
            "open_ports": [80, 161, 443, 515, 631, 9100],
            "audit_method": "snmp_v2c",
            "last_audit_status": "success",
            "last_audited_at": now - timedelta(minutes=6),
            "printer_info": {
                "page_count_total": 148920,
                "toners": [
                    {"name": "TK-8365K Siyah Toner", "percent": 68, "level": 68, "max_capacity": 100},
                    {"name": "TK-8365C Mavi (Cyan) Toner", "percent": 42, "level": 42, "max_capacity": 100},
                    {"name": "TK-8365M Kırmızı (Magenta) Toner", "percent": 14, "level": 14, "max_capacity": 100},
                    {"name": "TK-8365Y Sarı (Yellow) Toner", "percent": 81, "level": 81, "max_capacity": 100},
                ],
            },
            "interfaces": [
                {"name": "eth0", "mac_address": "00:17:C8:55:A9:12", "ip_address": "10.10.20.210", "subnet_mask": "255.255.255.0", "speed_mbps": 1000, "admin_status": "up", "oper_status": "up"},
            ],
            "software": [],
        },
        {
            "ip_address": "10.10.30.99",
            "hostname": "BACKUP-NAS-01",
            "mac_address": "00:11:32:B4:77:09",
            "vendor": "Synology Incorporated",
            "device_type": "storage",
            "os_name": "Synology DSM 7.2.1",
            "os_version": "7.2.1-69057",
            "manufacturer": "Synology",
            "model": "RS2423RP+",
            "serial_number": "2380TQR90112",
            "uptime_seconds": 4120000,
            "status": "offline",
            "latency_ms": None,
            "open_ports": [22, 161, 445, 5000, 5001],
            "audit_method": "snmp_v2c",
            "last_audit_status": "failed",
            "last_audit_error": "Son taramada zaman aşımı: Cihaz ping/ARP yanıtı vermedi.",
            "last_audited_at": now - timedelta(days=1),
            "interfaces": [
                {"name": "bond0", "mac_address": "00:11:32:B4:77:09", "ip_address": "10.10.30.99", "subnet_mask": "255.255.255.0", "speed_mbps": 10000, "admin_status": "up", "oper_status": "down"},
            ],
            "software": [],
        },
    ]

    created_count = 0
    seeded_assets_map: dict[str, Asset] = {}
    for item in demo_assets:
        existing = db.query(Asset).filter(Asset.ip_address == item["ip_address"]).first()
        if existing:
            seeded_assets_map[existing.ip_address] = existing
            continue
        interfaces = item.pop("interfaces", [])
        software = item.pop("software", [])
        asset = Asset(first_seen_at=now - timedelta(days=14), last_seen_at=now - timedelta(minutes=5), **item)
        db.add(asset)
        db.flush()
        for nic in interfaces:
            db.add(NetworkInterface(asset_id=asset.id, **nic))
        for sw in software:
            db.add(InstalledSoftware(asset_id=asset.id, **sw))
        db.flush()
        db.refresh(asset)
        sam.sync_asset_software(db, asset)
        seeded_assets_map[asset.ip_address] = asset
        created_count += 1

    # OU varlık sayılarını güncelle
    for ou in db.query(ADOrganizationalUnit).filter(ADOrganizationalUnit.domain_id == ad_domain.id).all():
        ou.asset_count = db.query(Asset).filter(Asset.ad_ou_id == ou.id).count()

    # 4. SAM Yazılım Sınıflandırmaları & Lisans Havuzu
    for cat in db.query(SoftwareCatalog).all():
        low = cat.normalized_name
        if "utorrent" in low:
            cat.classification = "BLACKLIST"
        elif "crowdstrike" in low:
            cat.classification = "MANDATORY"
        elif any(k in low for k in ("microsoft edge", "google chrome", "microsoft 365", "sap gui")):
            cat.classification = "WHITELIST"
    db.flush()
    sam.recalculate_counts(db)

    if db.query(SoftwareLicense).count() == 0:
        m365_cat = db.query(SoftwareCatalog).filter(SoftwareCatalog.normalized_name.like("%microsoft 365%")).first()
        sap_cat = db.query(SoftwareCatalog).filter(SoftwareCatalog.normalized_name.like("%sap gui%")).first()
        cs_cat = db.query(SoftwareCatalog).filter(SoftwareCatalog.normalized_name.like("%crowdstrike%")).first()
        db.add_all([
            SoftwareLicense(
                catalog_id=m365_cat.id if m365_cat else None,
                software_name_pattern="Microsoft 365 Apps",
                match_mode="name_contains",
                vendor="Microsoft Corporation",
                license_type="Subscription",
                purchased_seats=1,
                cost_per_seat=4200.0,
                total_cost=4200.0,
                currency="TRY",
                license_key_encrypted=crypto.encrypt("O365-CORP-2026-DEMO"),
                purchase_date=now - timedelta(days=200),
                expiration_date=now + timedelta(days=165),
                notes="Finans ve İK departmanı kurumsal abonelik havuzu (Bilerek 1 koltuk girildi — OVER_LICENSED örneği).",
            ),
            SoftwareLicense(
                catalog_id=sap_cat.id if sap_cat else None,
                software_name_pattern="SAP GUI for Windows 8.00",
                match_mode="catalog",
                vendor="SAP SE",
                license_type="Volume",
                purchased_seats=10,
                cost_per_seat=8500.0,
                total_cost=85000.0,
                currency="TRY",
                purchase_date=now - timedelta(days=340),
                expiration_date=now + timedelta(days=18),
                notes="ERP istemci toplu lisansı — yenileme tarihi yaklaşıyor (EXPIRING_SOON).",
            ),
            SoftwareLicense(
                catalog_id=cs_cat.id if cs_cat else None,
                software_name_pattern="CrowdStrike Falcon Sensor",
                match_mode="name_contains",
                vendor="CrowdStrike, Inc.",
                license_type="Subscription",
                purchased_seats=25,
                cost_per_seat=1950.0,
                total_cost=48750.0,
                currency="TRY",
                purchase_date=now - timedelta(days=120),
                expiration_date=now + timedelta(days=245),
                notes="Kurumsal zorunlu EDR/Antivirüs ajan lisansı.",
            ),
        ])

    # 5. Snapshot & Change Log Geçmişi (Finans PC üzerinde donanım & yazılım farkları)
    fin_pc = seeded_assets_map.get("10.10.20.45")
    if fin_pc and db.query(AssetSnapshot).filter(AssetSnapshot.asset_id == fin_pc.id).count() == 0:
        curr_payload = diff_engine.build_snapshot_payload(fin_pc)
        # Önceki (v1) anlık görüntüyü simüle et: 16 GB RAM vardı, CrowdStrike kuruluydu, AnyDesk & uTorrent yoktu
        prev_payload = json_deep_copy(curr_payload)
        prev_payload["ram_bytes"] = 16 * 1024 ** 3
        prev_payload["ip_address"] = "10.10.20.145"
        prev_software = [s for s in prev_payload.get("software", []) if s["name"].lower() not in ("anydesk", "utorrent web")]
        prev_software.append({"name": "CrowdStrike Falcon Sensor", "version": "7.18.18804.0", "publisher": "CrowdStrike, Inc."})
        prev_payload["software"] = sorted(prev_software, key=lambda x: x["name"].lower())

        snap_v1 = AssetSnapshot(
            asset_id=fin_pc.id,
            snapshot_hash=diff_engine.compute_hash(prev_payload),
            trigger_source="scan",
            inventory_data=prev_payload,
            hardware_summary={"ram_bytes": 16 * 1024**3, "cpu_cores": 16, "disk_count": 1, "software_count": len(prev_software)},
            created_at=now - timedelta(days=2),
        )
        db.add(snap_v1)
        db.flush()

        snap_v2 = AssetSnapshot(
            asset_id=fin_pc.id,
            snapshot_hash=diff_engine.compute_hash(curr_payload),
            trigger_source="scan",
            inventory_data=curr_payload,
            hardware_summary={"ram_bytes": fin_pc.ram_bytes, "cpu_cores": fin_pc.cpu_cores, "disk_count": len(fin_pc.disks or []), "software_count": len(fin_pc.software or [])},
            created_at=now - timedelta(minutes=10),
        )
        db.add(snap_v2)
        db.flush()
        fin_pc.last_snapshot_at = snap_v2.created_at
        diff_engine.diff_snapshots(
            db=db,
            asset=fin_pc,
            prev_data=prev_payload,
            curr_data=curr_payload,
            snapshot_id=snap_v2.id,
            previous_snapshot_id=snap_v1.id,
        )

    # Diğer cihazların başlangıç snapshot'larını al
    for asset in seeded_assets_map.values():
        if asset.ip_address != "10.10.20.45" and db.query(AssetSnapshot).filter(AssetSnapshot.asset_id == asset.id).count() == 0:
            diff_engine.record_snapshot_and_diff(db, asset, trigger_source="demo_seed")

    # 6. AD Scan Queue örnekleri
    if db.query(ScanQueueItem).count() == 0:
        dc_asset = seeded_assets_map.get("10.10.20.10")
        db.add_all([
            ScanQueueItem(
                asset_id=dc_asset.id if dc_asset else None,
                domain_id=ad_domain.id,
                target_host="CORP-DC01.corp.local",
                ip_address="10.10.20.10",
                hostname="CORP-DC01",
                source="ad_sync",
                priority=20,
                status="completed",
                attempts=1,
                scheduled_at=now - timedelta(minutes=18),
                started_at=now - timedelta(minutes=14),
                completed_at=now - timedelta(minutes=12),
            ),
            ScanQueueItem(
                asset_id=fin_pc.id if fin_pc else None,
                domain_id=ad_domain.id,
                target_host="FIN-WS-045.corp.local",
                ip_address="10.10.20.45",
                hostname="FIN-WS-045",
                source="ad_sync",
                priority=50,
                status="pending",
                attempts=0,
                scheduled_at=now - timedelta(minutes=4),
            ),
        ])

    # 7. Örnek tarama görevi ve uyarılar
    if db.query(ScanJob).count() == 0:
        job = ScanJob(
            name="Simülasyon VLAN 10-30 Keşif Taraması",
            target_cidr="10.10.0.0/16",
            status="completed",
            total_hosts=8,
            scanned_hosts=8,
            online_hosts=7,
            audited_hosts=7,
            progress_pct=100.0,
            started_at=now - timedelta(minutes=15),
            completed_at=now - timedelta(minutes=12),
        )
        db.add(job)
        db.flush()
        db.add_all([
            ScanLog(scan_job_id=job.id, level="INFO", message="Örnek kurumsal ağ envanteri simülasyonu başlatıldı."),
            ScanLog(scan_job_id=job.id, level="SUCCESS", target_ip="10.10.20.10", message="CORP-DC01: WinRM derin denetim tamamlandı (4 yazılım, 2 NVMe/SSD disk, OA3x anahtar)."),
            ScanLog(scan_job_id=job.id, level="INFO", target_ip="10.10.20.62", message="Protokol otomatik geçişi (fallback): winrm başarısız -> wmi_rpc başarılı"),
            ScanLog(scan_job_id=job.id, level="SUCCESS", target_ip="10.10.30.21", message="erp-app-01: SSH envanteri başarıyla toplandı (Ubuntu 24.04.1 LTS)."),
            ScanLog(scan_job_id=job.id, level="SUCCESS", target_ip="10.10.10.2", message="CORE-SW-01: SNMP v2c arayüz ve Bridge-MIB MAC tablosu güncellendi."),
            ScanLog(scan_job_id=job.id, level="WARN", target_ip="10.10.30.99", message="BACKUP-NAS-01 yanıt vermiyor — durum OFFLINE olarak işaretlendi."),
        ])

    if db.query(DiscoveryAlert).count() == 0:
        db.add_all([
            DiscoveryAlert(
                severity="critical",
                category="status_change",
                title="Kritik Depolama Çevrimdışı: BACKUP-NAS-01",
                message="10.10.30.99 adresindeki Synology RS2423RP+ son planlı taramada erişilemedi.",
            ),
            DiscoveryAlert(
                severity="info",
                category="new_asset",
                title="Yeni İş İstasyonu Keşfedildi: FIN-WS-045",
                message="10.10.20.45 (Dell Inc.) WinRM ile doğrulandı ve envantere eklendi.",
            ),
        ])

    db.commit()
    return {"seeded_assets": created_count}


def json_deep_copy(obj: dict) -> dict:
    import json

    return json.loads(json.dumps(obj))
