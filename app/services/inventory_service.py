import base64
import csv
import io
import ipaddress
import json
import os
import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.active_directory import ADOrganizationalUnit
from app.models.asset import Asset, DiscoveryAlert, InstalledSoftware, NetworkInterface
from app.models.scan_job import ScanJob
from app.models.snapshot import AssetChangeLog
from app.scanners.classifier import classify_device
from app.scanners.oui_lookup import lookup_vendor, normalize_mac
from app.scanners.windows_auditor import mask_product_key
from app.services.crypto import get_crypto_service
from app.services.sam_service import get_sam_service
from app.services.snapshot_diff_service import get_snapshot_diff_engine


PC_HOSTNAME_PATTERNS = (
    "-pc", "_pc", "desktop-", "desktop_", "laptop-", "laptop_", "win-", "win_",
    "-laptop", "-dt", "-nb", "-ws", "workstation", "notebook", "bilgisayar", "istemci",
    "dellpro", "thinkpad", "probook", "latitude", "optiplex", "vostro", "pavilion", "surface"
)


def _is_pc_hostname_pattern(name: Optional[str]) -> bool:
    if not name:
        return False
    lower = name.lower()
    return any(p in lower for p in PC_HOSTNAME_PATTERNS)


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


def extract_cn_from_subject(subject_str: Optional[str]) -> Optional[str]:
    if not subject_str:
        return None
    import re
    m = re.search(r"(?:^|[,/])\s*CN=([^,/\n]+)", subject_str, re.IGNORECASE)
    if m:
        cn = m.group(1).strip().strip('"').strip("'")
        if cn and not cn.startswith("*.") and cn.lower() not in ("localhost", "default", "none"):
            return cn
    return None


def extract_web_details(web_fingerprint: Optional[dict[str, Any]]) -> tuple[Optional[str], Optional[str]]:
    if not web_fingerprint or not isinstance(web_fingerprint, dict):
        return None, None
    title = None
    ssl_cn = None
    for port_str, info in web_fingerprint.items():
        if not isinstance(info, dict):
            continue
        if not title and info.get("title"):
            title = info["title"]
        if not ssl_cn and info.get("ssl_subject"):
            ssl_cn = extract_cn_from_subject(info["ssl_subject"])
    return title, ssl_cn


def determine_device_hostname(
    device_type: Optional[str],
    ip_address: str,
    vendor: Optional[str] = None,
    snmp_sys_name: Optional[str] = None,
    web_title: Optional[str] = None,
    ssl_cn: Optional[str] = None,
    fcrdns_hostname: Optional[str] = None,
    existing_hostname: Optional[str] = None,
    is_locked: bool = False,
) -> Optional[str]:
    """
    Ağ ve NAS cihazlarında 4 aşamalı isim önceliği:
    1. SNMP sysName (1.3.6.1.2.1.1.5.0)
    2. HTTP/HTTPS <title> veya SSL Sertifikası CN bilgisi
    3. Doğrulanmış (FCrDNS geçmiş) DNS adı
    4. Hiçbiri yoksa üretici + IP bazlı temiz isim (Örn: WatchGuard-101.2, Synology-NAS-101.124)

    Kilitli cihazların ismi kesinlikle korunur.
    """
    if is_locked and existing_hostname:
        return existing_hostname

    is_net_or_storage = False
    if device_type in ("Switch / Router / Firewall", "storage", "NAS / Depolama"):
        is_net_or_storage = True
    elif _is_network_storage_vendor(vendor):
        is_net_or_storage = True

    if not is_net_or_storage:
        return fcrdns_hostname or existing_hostname

    # 1. SNMP sysName (1.3.6.1.2.1.1.5.0)
    if snmp_sys_name and str(snmp_sys_name).strip():
        clean_snmp = str(snmp_sys_name).strip()
        short_snmp = clean_snmp.split(".")[0]
        if short_snmp and not _is_pc_hostname_pattern(short_snmp):
            return short_snmp

    # 2. HTTP/HTTPS <title> veya SSL Sertifikası CN bilgisi
    if ssl_cn and str(ssl_cn).strip():
        clean_cn = str(ssl_cn).strip()
        short_cn = clean_cn.split(".")[0]
        if short_cn and not _is_pc_hostname_pattern(short_cn):
            return short_cn

    if web_title and str(web_title).strip():
        import re
        t = str(web_title).strip()
        t_clean = re.sub(r"\s*[-–|].*$", "", t).strip()
        if t_clean and t_clean.lower() not in (
            "login", "sign in", "giriş", "welcome", "index", "home", "default", "web management"
        ):
            if not _is_pc_hostname_pattern(t_clean):
                return t_clean[:64]

    # 3. Doğrulanmış (FCrDNS geçmiş) DNS adı
    if fcrdns_hostname and str(fcrdns_hostname).strip():
        clean_dns = str(fcrdns_hostname).strip().split(".")[0]
        if not _is_pc_hostname_pattern(clean_dns):
            return clean_dns

    # 4. Üretici + IP bazlı temiz isim (Örn: WatchGuard-101.2, Synology-NAS-101.124)
    v_clean = "Network"
    if vendor:
        v_low = vendor.lower()
        if "watchguard" in v_low:
            v_clean = "WatchGuard"
        elif "synology" in v_low:
            v_clean = "Synology-NAS"
        elif "cisco" in v_low:
            v_clean = "Cisco"
        elif "ruijie" in v_low:
            v_clean = "Ruijie"
        elif "mikrotik" in v_low:
            v_clean = "MikroTik"
        elif "fortinet" in v_low or "fortigate" in v_low:
            v_clean = "FortiGate"
        elif "ubiquiti" in v_low or "unifi" in v_low:
            v_clean = "Ubiquiti"
        elif "zyxel" in v_low:
            v_clean = "Zyxel"
        elif "aruba" in v_low or "procurve" in v_low:
            v_clean = "Aruba"
        elif "juniper" in v_low:
            v_clean = "Juniper"
        elif "draytek" in v_low:
            v_clean = "DrayTek"
        elif "qnap" in v_low:
            v_clean = "QNAP-NAS"
        else:
            v_clean = vendor.split()[0].replace(",", "")

    ip_parts = ip_address.split(".")
    if len(ip_parts) == 4:
        suffix = f"{ip_parts[-2]}.{ip_parts[-1]}"
    else:
        suffix = ip_address.replace(":", "-")

    return f"{v_clean}-{suffix}"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def upsert_discovered_asset(
    db: Session,
    ip_address: str,
    discovery_data: dict[str, Any],
    audit_data: Optional[dict[str, Any]] = None,
    audit_error: Optional[str] = None,
    scan_job_id: Optional[int] = None,
    trigger_source: str = "scan",
) -> Asset:
    """
    Keşif ve (varsa) ajan-bağımsız denetim verilerini normalize edilmiş
    assets, network_interfaces, installed_software, SAM kataloğu ve anlık görüntü tablolarına kaydeder.
    """
    now = utcnow()

    # 1. Gelen MAC adresini tespit et ve normalize et
    incoming_mac = normalize_mac(discovery_data.get("mac_address")) if discovery_data.get("mac_address") else None
    if not incoming_mac and audit_data and "interfaces" in audit_data:
        for iface in audit_data.get("interfaces", []):
            m = normalize_mac(iface.get("mac_address"))
            if m:
                incoming_mac = m
                break

    # 2. MAC Adresi Bazlı Birincil Eşleştirme (Deduplication)
    asset: Optional[Asset] = None
    if incoming_mac:
        asset = db.query(Asset).filter(Asset.mac_address == incoming_mac).first()

    if asset:
        # Cihaz MAC ile bulundu. Eğer IP adresi değişmişse:
        if asset.ip_address != ip_address:
            conflict = db.query(Asset).filter(Asset.ip_address == ip_address, Asset.id != asset.id).first()
            if conflict:
                conflict.ip_address = f"old:{ip_address}-{conflict.id}"[:45]
                conflict.status = "offline"
                db.flush()
            asset.ip_address = ip_address
    else:
        # MAC ile bulunamadı: IP üzerinden kontrol et
        existing_by_ip = db.query(Asset).filter(Asset.ip_address == ip_address).first()
        if existing_by_ip:
            if incoming_mac and existing_by_ip.mac_address and existing_by_ip.mac_address != incoming_mac:
                # Aynı IP'de farklı bir fiziksel MAC! Eski kaydı boşalt, yeni cihaz oluştur
                existing_by_ip.ip_address = f"old:{ip_address}-{existing_by_ip.id}"[:45]
                existing_by_ip.status = "offline"
                db.flush()
                asset = Asset(ip_address=ip_address, mac_address=incoming_mac, first_seen_at=now)
                db.add(asset)
            elif incoming_mac and not existing_by_ip.mac_address:
                # Eski kayıt AD veya MAC'siz bir PC iken yeni keşfedilen bir ağ/depolama cihazıysa:
                in_vendor = discovery_data.get("vendor") or (audit_data or {}).get("manufacturer")
                in_type = discovery_data.get("device_type")
                if (
                    existing_by_ip.audit_method == "ad_ldap"
                    or existing_by_ip.device_type in ("windows_pc", "windows_server")
                ) and (
                    in_type in ("Switch / Router / Firewall", "storage", "NAS / Depolama")
                    or _is_network_storage_vendor(in_vendor)
                ):
                    existing_by_ip.ip_address = f"ad:{(existing_by_ip.hostname or 'host').lower()}-{existing_by_ip.id}"[:45]
                    existing_by_ip.status = "offline"
                    db.flush()
                    asset = Asset(ip_address=ip_address, mac_address=incoming_mac, first_seen_at=now)
                    db.add(asset)
                else:
                    existing_by_ip.mac_address = incoming_mac
                    asset = existing_by_ip
            else:
                asset = existing_by_ip
        else:
            # FQDN ile eşleşen AD stub kaydı var mı?
            cand_fqdn = (audit_data or {}).get("fqdn") or discovery_data.get("fqdn")
            if cand_fqdn:
                ad_match = (
                    db.query(Asset)
                    .filter(func.lower(Asset.fqdn) == str(cand_fqdn).lower(), Asset.ip_address.like("ad:%"))
                    .first()
                )
                if ad_match:
                    ad_match.ip_address = ip_address
                    if incoming_mac:
                        ad_match.mac_address = incoming_mac
                    asset = ad_match

            if not asset:
                asset = Asset(ip_address=ip_address, mac_address=incoming_mac, first_seen_at=now)
                db.add(asset)

    is_new = asset.id is None
    previous_status = asset.status
    is_locked = bool(getattr(asset, "is_locked", False))

    # Keşif alanlarını güncelle
    asset.status = discovery_data.get("status", "online")
    asset.last_seen_at = now
    if discovery_data.get("latency_ms") is not None:
        asset.latency_ms = discovery_data["latency_ms"]
    if discovery_data.get("fqdn"):
        asset.fqdn = discovery_data["fqdn"]
    if incoming_mac and not asset.mac_address:
        asset.mac_address = incoming_mac
    if discovery_data.get("vendor") and not asset.vendor:
        asset.vendor = discovery_data["vendor"]
    if discovery_data.get("open_ports") is not None:
        asset.open_ports = sorted(set(int(p) for p in discovery_data["open_ports"]))
    if discovery_data.get("port_banners") is not None:
        asset.port_banners = discovery_data["port_banners"]

    # Kilitli değilse device_type güncelle
    if not is_locked and discovery_data.get("device_type"):
        asset.device_type = discovery_data["device_type"]

    if discovery_data.get("model") and not asset.model:
        asset.model = discovery_data["model"]
    if discovery_data.get("os_name") and not (audit_data and audit_data.get("os_name")):
        asset.os_name = discovery_data["os_name"]

    # Hostname belirleme (Kilitli ise mevcut isim korunur!)
    if not is_locked:
        w_title, w_cn = extract_web_details(discovery_data.get("web_fingerprint"))
        snmp_sys_name = (
            (audit_data or {}).get("hostname")
            or discovery_data.get("snmp_sys_name")
            or (discovery_data.get("snmp_data") or {}).get("sysName")
        )
        resolved_name = determine_device_hostname(
            device_type=asset.device_type,
            ip_address=ip_address,
            vendor=asset.vendor,
            snmp_sys_name=snmp_sys_name,
            web_title=w_title,
            ssl_cn=w_cn,
            fcrdns_hostname=discovery_data.get("hostname"),
            existing_hostname=asset.hostname,
            is_locked=is_locked,
        )
        if resolved_name:
            asset.hostname = resolved_name
    elif not asset.hostname and discovery_data.get("hostname"):
        asset.hostname = discovery_data["hostname"]

    # Denetim (WinRM / WMI-RPC / SSH / SNMP) verileri geldiyse uygula
    if audit_data:
        audit_fields = [
            "fqdn",
            "os_name",
            "os_version",
            "os_arch",
            "manufacturer",
            "model",
            "serial_number",
            "bios_serial",
            "motherboard_serial",
            "cpu_model",
            "cpu_cores",
            "ram_bytes",
            "uptime_seconds",
            "audit_method",
            "os_license_status",
            "windows_product_key_masked",
            "logged_in_user",
        ]
        if not is_locked:
            audit_fields.append("hostname")

        for field in audit_fields:
            val = audit_data.get(field)
            if val is not None and val != "":
                setattr(asset, field, val)

        raw_oa3x = audit_data.get("oa3x_product_key")
        if raw_oa3x:
            asset.windows_product_key_encrypted = get_crypto_service().encrypt(str(raw_oa3x))
            if not asset.windows_product_key_masked:
                asset.windows_product_key_masked = mask_product_key(str(raw_oa3x))

        if audit_data.get("manufacturer") and not asset.vendor:
            asset.vendor = audit_data["manufacturer"]

        for json_field in ("disks", "services", "local_users", "ram_slots", "gpu_info", "local_admins", "antivirus_status", "printer_info"):
            if audit_data.get(json_field) is not None:
                setattr(asset, json_field, audit_data[json_field])

        asset.last_audit_status = "success"
        asset.last_audit_error = None
        asset.last_audited_at = now

        db.flush()

        # Ağ arayüzlerini normalize et ve yenile
        if "interfaces" in audit_data and isinstance(audit_data["interfaces"], list):
            db.query(NetworkInterface).filter(NetworkInterface.asset_id == asset.id).delete()
            for iface in audit_data["interfaces"]:
                mac_val = normalize_mac(iface.get("mac_address"))
                if mac_val and not asset.mac_address:
                    asset.mac_address = mac_val
                db.add(
                    NetworkInterface(
                        asset_id=asset.id,
                        name=str(iface.get("name") or "eth")[:128],
                        description=iface.get("description"),
                        mac_address=mac_val,
                        ip_address=iface.get("ip_address"),
                        subnet_mask=iface.get("subnet_mask"),
                        gateway=iface.get("gateway"),
                        speed_mbps=iface.get("speed_mbps"),
                        admin_status=iface.get("admin_status"),
                        oper_status=iface.get("oper_status"),
                        is_dhcp=iface.get("is_dhcp"),
                        dns_servers=iface.get("dns_servers") or [],
                    )
                )

        # Kurulu yazılımları normalize et ve yenile
        if "software" in audit_data and isinstance(audit_data["software"], list):
            db.query(InstalledSoftware).filter(InstalledSoftware.asset_id == asset.id).delete()
            for sw in audit_data["software"]:
                sw_name = (sw.get("name") or "").strip()
                if not sw_name:
                    continue
                db.add(
                    InstalledSoftware(
                        asset_id=asset.id,
                        name=sw_name[:255],
                        version=(sw.get("version") or None),
                        publisher=(sw.get("publisher") or None),
                        install_date=(sw.get("install_date") or None),
                        size_kb=sw.get("size_kb"),
                        source=sw.get("source") or "unknown",
                    )
                )

        db.flush()
        db.refresh(asset)

        # SAM kataloğunu güncelle ve Snapshot & Diff analizini çalıştır
        get_sam_service().sync_asset_software(db, asset)
        get_snapshot_diff_engine().record_snapshot_and_diff(
            db,
            asset,
            scan_job_id=scan_job_id,
            trigger_source=trigger_source,
        )
    elif audit_error:
        asset.last_audit_status = "failed"
        asset.last_audit_error = audit_error
        db.flush()
    else:
        if is_new:
            asset.audit_method = asset.audit_method or "discovery_only"
        db.flush()

    # Otomatik keşif uyarıları üret
    if is_new:
        db.add(
            DiscoveryAlert(
                asset_id=asset.id,
                severity="info",
                category="new_asset",
                title=f"Yeni Cihaz Keşfedildi: {ip_address}",
                message=(
                    f"{asset.hostname or ip_address} ({asset.device_type}) ağda tespit edildi. "
                    f"Üretici: {asset.vendor or 'Bilinmiyor'}, Açık Portlar: {asset.open_ports}"
                ),
            )
        )
    elif previous_status == "offline" and asset.status == "online":
        db.add(
            DiscoveryAlert(
                asset_id=asset.id,
                severity="info",
                category="status_change",
                title=f"Cihaz Çevrimiçi Oldu: {asset.hostname or ip_address}",
                message=f"{ip_address} adresindeki varlık yeniden erişilebilir durumda.",
            )
        )

    if audit_error:
        db.add(
            DiscoveryAlert(
                asset_id=asset.id,
                severity="warning",
                category="audit_failed",
                title=f"Denetim Başarısız: {asset.hostname or ip_address}",
                message=audit_error[:500],
            )
        )

    db.commit()
    db.refresh(asset)
    return asset


def mark_asset_offline(db: Session, ip_address: str) -> None:
    asset = db.query(Asset).filter(Asset.ip_address == ip_address).first()
    if asset and asset.status != "offline":
        asset.status = "offline"
        db.add(
            DiscoveryAlert(
                asset_id=asset.id,
                severity="warning",
                category="status_change",
                title=f"Cihaz Çevrimdışı: {asset.hostname or ip_address}",
                message=f"{ip_address} son taramada ICMP/ARP/TCP yanıtı vermedi.",
            )
        )
        db.commit()


def get_dashboard_stats(db: Session) -> dict[str, Any]:
    total_assets = db.query(func.count(Asset.id)).scalar() or 0
    online_assets = db.query(func.count(Asset.id)).filter(Asset.status == "online").scalar() or 0
    offline_assets = db.query(func.count(Asset.id)).filter(Asset.status == "offline").scalar() or 0
    audited_assets = db.query(func.count(Asset.id)).filter(Asset.last_audit_status == "success").scalar() or 0
    total_software = db.query(func.count(InstalledSoftware.id)).scalar() or 0
    unack_alerts = db.query(func.count(DiscoveryAlert.id)).filter(DiscoveryAlert.is_acknowledged.is_(False)).scalar() or 0
    critical_changes = (
        db.query(func.count(AssetChangeLog.id))
        .filter(AssetChangeLog.severity == "CRITICAL", AssetChangeLog.is_acknowledged.is_(False))
        .scalar()
        or 0
    )
    ad_ou_count = db.query(func.count(ADOrganizationalUnit.id)).scalar() or 0

    try:
        compliance = get_sam_service().generate_compliance_report(db)
        over_licensed_count = compliance["over_licensed_count"]
        blacklist_detections_count = len(compliance["blacklisted_detections"])
    except Exception:
        over_licensed_count = 0
        blacklist_detections_count = 0

    # İşletim sistemi dağılımı
    os_rows = (
        db.query(func.coalesce(Asset.os_name, "Bilinmeyen OS").label("label"), func.count(Asset.id))
        .group_by("label")
        .order_by(func.count(Asset.id).desc())
        .all()
    )
    os_distribution = [{"label": row[0], "count": row[1]} for row in os_rows]

    # Cihaz tipi dağılımı
    type_rows = (
        db.query(Asset.device_type, func.count(Asset.id))
        .group_by(Asset.device_type)
        .order_by(func.count(Asset.id).desc())
        .all()
    )
    device_type_distribution = [{"label": row[0], "count": row[1]} for row in type_rows]

    # Üretici dağılımı
    vendor_rows = (
        db.query(func.coalesce(Asset.vendor, "Bilinmiyor").label("label"), func.count(Asset.id))
        .group_by("label")
        .order_by(func.count(Asset.id).desc())
        .limit(8)
        .all()
    )
    vendor_distribution = [{"label": row[0], "count": row[1]} for row in vendor_rows]

    recent_alerts = (
        db.query(DiscoveryAlert)
        .order_by(DiscoveryAlert.created_at.desc())
        .limit(12)
        .all()
    )
    recent_scans = (
        db.query(ScanJob)
        .order_by(ScanJob.created_at.desc())
        .limit(6)
        .all()
    )

    return {
        "total_assets": total_assets,
        "online_assets": online_assets,
        "offline_assets": offline_assets,
        "audited_assets": audited_assets,
        "total_software_records": total_software,
        "unacknowledged_alerts": unack_alerts,
        "critical_changes_count": critical_changes,
        "over_licensed_count": over_licensed_count,
        "blacklist_detections_count": blacklist_detections_count,
        "ad_ou_count": ad_ou_count,
        "os_distribution": os_distribution,
        "device_type_distribution": device_type_distribution,
        "vendor_distribution": vendor_distribution,
        "recent_alerts": recent_alerts,
        "recent_scans": [
            {
                "id": s.id,
                "name": s.name,
                "target_cidr": s.target_cidr,
                "status": s.status,
                "progress_pct": s.progress_pct,
                "online_hosts": s.online_hosts,
                "audited_hosts": s.audited_hosts,
                "created_at": s.created_at,
            }
            for s in recent_scans
        ],
    }


def export_assets_csv(assets: list[Asset]) -> bytes:
    """UTF-8 BOM ile Excel uyumlu CSV çıktısı üretir."""
    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=";")
    writer.writerow([
        "ID",
        "IP Adresi",
        "Hostname",
        "FQDN",
        "MAC Adresi",
        "Üretici (Vendor)",
        "Cihaz Tipi",
        "İşletim Sistemi",
        "OS Sürümü",
        "Model",
        "Seri No",
        "CPU",
        "Çekirdek",
        "RAM (GB)",
        "Durum",
        "Açık Portlar",
        "Denetim Yöntemi",
        "Denetim Durumu",
        "Yazılım Sayısı",
        "Son Görülme",
        "Son Denetim",
    ])
    for a in assets:
        ram_gb = round(a.ram_bytes / (1024 ** 3), 2) if a.ram_bytes else ""
        writer.writerow([
            a.id,
            a.ip_address,
            a.hostname or "",
            a.fqdn or "",
            a.mac_address or "",
            a.vendor or "",
            a.device_type,
            a.os_name or "",
            a.os_version or "",
            a.model or "",
            a.serial_number or "",
            a.cpu_model or "",
            a.cpu_cores or "",
            ram_gb,
            a.status,
            ", ".join(str(p) for p in (a.open_ports or [])),
            a.audit_method or "",
            a.last_audit_status,
            len(a.software or []),
            a.last_seen_at.isoformat() if a.last_seen_at else "",
            a.last_audited_at.isoformat() if a.last_audited_at else "",
        ])
    return ("\ufeff" + buf.getvalue()).encode("utf-8")


def export_assets_xlsx(assets: list[Asset]) -> bytes:
    """OpenPyXL ile kurumsal çoklu çalışma sayfalı (Envanter, Arayüzler, Yazılımlar) Excel raporu üretir."""
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill

    wb = Workbook()
    header_fill = PatternFill(start_color="0F172A", end_color="0F172A", fill_type="solid")
    header_font = Font(color="F8FAFC", bold=True, size=10)

    # Sayfa 1: Varlık Envanteri
    ws1 = wb.active
    ws1.title = "Varlık Envanteri"
    headers1 = [
        "IP Adresi", "Hostname", "MAC Adresi", "Üretici", "Cihaz Tipi",
        "İşletim Sistemi", "Model", "Seri No", "CPU", "Çekirdek",
        "RAM (GB)", "Durum", "Açık Portlar", "Denetim Yöntemi", "Yazılım Sayısı", "Son Görülme"
    ]
    ws1.append(headers1)
    for cell in ws1[1]:
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal="left", vertical="center")

    for a in assets:
        ram_gb = round(a.ram_bytes / (1024 ** 3), 2) if a.ram_bytes else None
        ws1.append([
            a.ip_address,
            a.hostname or "-",
            a.mac_address or "-",
            a.vendor or "-",
            a.device_type,
            f"{a.os_name or ''} {a.os_version or ''}".strip() or "-",
            a.model or "-",
            a.serial_number or "-",
            a.cpu_model or "-",
            a.cpu_cores,
            ram_gb,
            a.status.upper(),
            ", ".join(str(p) for p in (a.open_ports or [])),
            a.audit_method or "-",
            len(a.software or []),
            a.last_seen_at.strftime("%Y-%m-%d %H:%M") if a.last_seen_at else "-",
        ])

    # Sayfa 2: Ağ Arayüzleri
    ws2 = wb.create_sheet("Ağ Arayüzleri")
    ws2.append(["Varlık IP", "Hostname", "Arayüz", "MAC", "IP", "Maske", "Gateway", "Hız (Mbps)", "Durum"])
    for cell in ws2[1]:
        cell.fill = header_fill
        cell.font = header_font
    for a in assets:
        for nic in a.interfaces or []:
            ws2.append([
                a.ip_address,
                a.hostname or "-",
                nic.name,
                nic.mac_address or "-",
                nic.ip_address or "-",
                nic.subnet_mask or "-",
                nic.gateway or "-",
                nic.speed_mbps,
                nic.oper_status or "-",
            ])

    # Sayfa 3: Kurulu Yazılımlar
    ws3 = wb.create_sheet("Kurulu Yazılımlar")
    ws3.append(["Varlık IP", "Hostname", "Yazılım Adı", "Sürüm", "Yayıncı", "Kaynak"])
    for cell in ws3[1]:
        cell.fill = header_fill
        cell.font = header_font
    for a in assets:
        for sw in a.software or []:
            ws3.append([
                a.ip_address,
                a.hostname or "-",
                sw.name,
                sw.version or "-",
                sw.publisher or "-",
                sw.source,
            ])

    for ws in (ws1, ws2, ws3):
        ws.freeze_panes = "A2"
        for col in ws.columns:
            max_len = max((len(str(c.value or "")) for c in col), default=10)
            ws.column_dimensions[col[0].column_letter].width = min(max_len + 4, 42)

    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


def _serialize_asset_full(a: Asset) -> dict[str, Any]:
    return {
        "ip_address": a.ip_address,
        "hostname": a.hostname,
        "fqdn": a.fqdn,
        "mac_address": a.mac_address,
        "vendor": a.vendor,
        "device_type": a.device_type,
        "os_name": a.os_name,
        "os_version": a.os_version,
        "os_arch": a.os_arch,
        "manufacturer": a.manufacturer,
        "model": a.model,
        "serial_number": a.serial_number,
        "bios_serial": a.bios_serial,
        "motherboard_serial": a.motherboard_serial,
        "cpu_model": a.cpu_model,
        "cpu_cores": a.cpu_cores,
        "ram_bytes": a.ram_bytes,
        "ram_slots": a.ram_slots or [],
        "gpu_info": a.gpu_info or [],
        "uptime_seconds": a.uptime_seconds,
        "windows_product_key_masked": a.windows_product_key_masked,
        "os_license_status": a.os_license_status,
        "logged_in_user": a.logged_in_user,
        "local_admins": a.local_admins or [],
        "antivirus_status": a.antivirus_status or {},
        "printer_info": a.printer_info or {},
        "ad_distinguished_name": a.ad_distinguished_name,
        "ad_last_logon": a.ad_last_logon.isoformat() if a.ad_last_logon else None,
        "status": a.status,
        "latency_ms": a.latency_ms,
        "open_ports": a.open_ports or [],
        "port_banners": a.port_banners or {},
        "disks": a.disks or [],
        "services": a.services or [],
        "local_users": a.local_users or [],
        "tags": a.tags or [],
        "notes": a.notes,
        "audit_method": a.audit_method,
        "last_audit_status": a.last_audit_status,
        "last_audit_error": a.last_audit_error,
        "first_seen_at": a.first_seen_at.isoformat() if a.first_seen_at else None,
        "last_seen_at": a.last_seen_at.isoformat() if a.last_seen_at else None,
        "last_audited_at": a.last_audited_at.isoformat() if a.last_audited_at else None,
        "last_snapshot_at": a.last_snapshot_at.isoformat() if a.last_snapshot_at else None,
        "interfaces": [
            {
                "name": nic.name,
                "description": nic.description,
                "mac_address": nic.mac_address,
                "ip_address": nic.ip_address,
                "subnet_mask": nic.subnet_mask,
                "gateway": nic.gateway,
                "speed_mbps": nic.speed_mbps,
                "admin_status": nic.admin_status,
                "oper_status": nic.oper_status,
                "is_dhcp": nic.is_dhcp,
                "dns_servers": nic.dns_servers or [],
            }
            for nic in (a.interfaces or [])
        ],
        "software": [
            {
                "name": sw.name,
                "version": sw.version,
                "publisher": sw.publisher,
                "install_date": sw.install_date,
                "size_kb": sw.size_kb,
                "source": sw.source,
            }
            for sw in (a.software or [])
        ],
    }


def export_assets_json(assets: list[Asset]) -> bytes:
    """Tüm varlıkları, ağ arayüzlerini ve yazılımları tam kayıpsız JSON yedeği olarak dışa aktarır."""
    payload = {
        "schema_version": 1,
        "exported_at": utcnow().isoformat(),
        "asset_count": len(assets),
        "assets": [_serialize_asset_full(a) for a in assets],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")


def create_sqlite_backup_bytes(db_path: Path) -> bytes:
    """WAL modunda çalışan SQLite veritabanının tutarlı anlık kopyasını (.db) oluşturur."""
    fd, tmp_name = tempfile.mkstemp(prefix="netpulse_backup_", suffix=".db")
    os.close(fd)
    src_conn: Optional[sqlite3.Connection] = None
    dst_conn: Optional[sqlite3.Connection] = None
    try:
        src_conn = sqlite3.connect(str(db_path), timeout=10.0)
        dst_conn = sqlite3.connect(tmp_name)
        src_conn.backup(dst_conn)
        dst_conn.commit()
        dst_conn.close()
        dst_conn = None
        src_conn.close()
        src_conn = None
        return Path(tmp_name).read_bytes()
    finally:
        if dst_conn is not None:
            dst_conn.close()
        if src_conn is not None:
            src_conn.close()
        try:
            os.remove(tmp_name)
        except OSError:
            pass


_ALLOWED_DEVICE_TYPES = {
    "windows_server",
    "windows_pc",
    "linux_server",
    "macos",
    "network_device",
    "printer",
    "storage",
    "unknown",
}

_HEADER_ALIASES = {
    "ip": "ip_address",
    "ip adresi": "ip_address",
    "ip_address": "ip_address",
    "ipaddress": "ip_address",
    "varlık ip": "ip_address",
    "hostname": "hostname",
    "host": "hostname",
    "cihaz adı": "hostname",
    "ad": "hostname",
    "fqdn": "fqdn",
    "mac": "mac_address",
    "mac adresi": "mac_address",
    "mac_address": "mac_address",
    "üretici": "vendor",
    "üretici (vendor)": "vendor",
    "vendor": "vendor",
    "cihaz tipi": "device_type",
    "tip": "device_type",
    "device_type": "device_type",
    "işletim sistemi": "os_name",
    "os": "os_name",
    "os_name": "os_name",
    "os sürümü": "os_version",
    "sürüm": "os_version",
    "os_version": "os_version",
    "os mimarisi": "os_arch",
    "os_arch": "os_arch",
    "üretici firma": "manufacturer",
    "manufacturer": "manufacturer",
    "model": "model",
    "seri no": "serial_number",
    "serial": "serial_number",
    "serial_number": "serial_number",
    "cpu": "cpu_model",
    "işlemci": "cpu_model",
    "cpu_model": "cpu_model",
    "çekirdek": "cpu_cores",
    "cpu_cores": "cpu_cores",
    "cores": "cpu_cores",
    "ram (gb)": "ram_gb",
    "ram_gb": "ram_gb",
    "ram": "ram_gb",
    "ram_bytes": "ram_bytes",
    "durum": "status",
    "status": "status",
    "açık portlar": "open_ports",
    "open_ports": "open_ports",
    "ports": "open_ports",
    "denetim yöntemi": "audit_method",
    "audit_method": "audit_method",
    "denetim durumu": "last_audit_status",
    "last_audit_status": "last_audit_status",
    "notlar": "notes",
    "notes": "notes",
}


def _clean_cell(val: Any) -> Optional[str]:
    if val is None:
        return None
    s = str(val).strip()
    if not s or s == "-":
        return None
    return s


def _parse_int_safe(val: Any) -> Optional[int]:
    s = _clean_cell(val)
    if s is None:
        return None
    try:
        return int(float(s.replace(",", ".")))
    except (ValueError, TypeError):
        return None


def _parse_ports(val: Any) -> Optional[list[int]]:
    if val is None:
        return None
    if isinstance(val, list):
        out = []
        for x in val:
            try:
                p = int(x)
                if 1 <= p <= 65535:
                    out.append(p)
            except (ValueError, TypeError):
                pass
        return sorted(set(out))
    s = _clean_cell(val)
    if not s:
        return []
    out = []
    for part in s.replace(";", ",").split(","):
        part = part.strip()
        if part.isdigit():
            p = int(part)
            if 1 <= p <= 65535:
                out.append(p)
    return sorted(set(out))


def _normalize_tabular_row(raw_row: dict[str, Any]) -> dict[str, Any]:
    mapped: dict[str, Any] = {}
    for raw_k, raw_v in raw_row.items():
        if raw_k is None:
            continue
        key_norm = str(raw_k).strip().lower()
        canonical = _HEADER_ALIASES.get(key_norm)
        if not canonical:
            continue
        cleaned = _clean_cell(raw_v)
        if cleaned is not None:
            mapped[canonical] = cleaned

    if "ram_gb" in mapped and "ram_bytes" not in mapped:
        try:
            gb = float(str(mapped.pop("ram_gb")).replace(",", "."))
            if gb > 0:
                mapped["ram_bytes"] = int(gb * (1024 ** 3))
        except (ValueError, TypeError):
            pass
    elif "ram_gb" in mapped:
        mapped.pop("ram_gb", None)

    if "cpu_cores" in mapped:
        mapped["cpu_cores"] = _parse_int_safe(mapped["cpu_cores"])
    if "ram_bytes" in mapped:
        mapped["ram_bytes"] = _parse_int_safe(mapped["ram_bytes"])
    if "open_ports" in mapped:
        mapped["open_ports"] = _parse_ports(mapped["open_ports"]) or []
    return mapped


def _parse_csv_records(text: str) -> list[dict[str, Any]]:
    clean_text = text.lstrip("\ufeff")
    first_line = clean_text.splitlines()[0] if clean_text.splitlines() else ""
    delimiter = ";" if first_line.count(";") >= first_line.count(",") else ","
    reader = csv.DictReader(io.StringIO(clean_text), delimiter=delimiter)
    return [_normalize_tabular_row(row) for row in reader]


def _parse_xlsx_records(raw_bytes: bytes) -> list[dict[str, Any]]:
    from openpyxl import load_workbook

    wb = load_workbook(io.BytesIO(raw_bytes), data_only=True, read_only=True)
    try:
        sheet = wb["Varlık Envanteri"] if "Varlık Envanteri" in wb.sheetnames else wb.active
        rows_iter = sheet.iter_rows(values_only=True)
        headers = next(rows_iter, None)
        if not headers:
            return []
        header_names = [str(h).strip() if h is not None else "" for h in headers]

        records_by_ip: dict[str, dict[str, Any]] = {}
        ordered_records: list[dict[str, Any]] = []
        for row_vals in rows_iter:
            if not any(v is not None and str(v).strip() != "" for v in row_vals):
                continue
            raw_dict = {header_names[i]: row_vals[i] for i in range(min(len(header_names), len(row_vals)))}
            norm = _normalize_tabular_row(raw_dict)
            if norm.get("ip_address"):
                records_by_ip[norm["ip_address"]] = norm
            ordered_records.append(norm)

        # Ağ Arayüzleri sayfasını eşleştir
        if "Ağ Arayüzleri" in wb.sheetnames:
            ws_nic = wb["Ağ Arayüzleri"]
            nic_rows = ws_nic.iter_rows(values_only=True)
            nic_headers = [str(h).strip().lower() if h is not None else "" for h in (next(nic_rows, None) or [])]
            for row_vals in nic_rows:
                if not nic_headers or not any(row_vals):
                    continue
                rd = {nic_headers[i]: row_vals[i] for i in range(min(len(nic_headers), len(row_vals)))}
                owner_ip = _clean_cell(rd.get("varlık ip") or rd.get("ip_address") or rd.get("ip"))
                if owner_ip and owner_ip in records_by_ip:
                    records_by_ip[owner_ip].setdefault("interfaces", []).append({
                        "name": _clean_cell(rd.get("arayüz") or rd.get("name")) or "eth0",
                        "mac_address": normalize_mac(_clean_cell(rd.get("mac") or rd.get("mac_address"))),
                        "ip_address": _clean_cell(rd.get("ip")) or owner_ip,
                        "subnet_mask": _clean_cell(rd.get("maske") or rd.get("subnet_mask")),
                        "gateway": _clean_cell(rd.get("gateway")),
                        "speed_mbps": _parse_int_safe(rd.get("hız (mbps)") or rd.get("speed_mbps")),
                        "oper_status": _clean_cell(rd.get("durum") or rd.get("oper_status")),
                    })

        # Kurulu Yazılımlar sayfasını eşleştir
        if "Kurulu Yazılımlar" in wb.sheetnames:
            ws_sw = wb["Kurulu Yazılımlar"]
            sw_rows = ws_sw.iter_rows(values_only=True)
            sw_headers = [str(h).strip().lower() if h is not None else "" for h in (next(sw_rows, None) or [])]
            for row_vals in sw_rows:
                if not sw_headers or not any(row_vals):
                    continue
                rd = {sw_headers[i]: row_vals[i] for i in range(min(len(sw_headers), len(row_vals)))}
                owner_ip = _clean_cell(rd.get("varlık ip") or rd.get("ip_address") or rd.get("ip"))
                sw_name = _clean_cell(rd.get("yazılım adı") or rd.get("name"))
                if owner_ip and sw_name and owner_ip in records_by_ip:
                    records_by_ip[owner_ip].setdefault("software", []).append({
                        "name": sw_name,
                        "version": _clean_cell(rd.get("sürüm") or rd.get("version")),
                        "publisher": _clean_cell(rd.get("yayıncı") or rd.get("publisher")),
                        "source": _clean_cell(rd.get("kaynak") or rd.get("source")) or "imported_xlsx",
                    })

        return ordered_records
    finally:
        wb.close()


def _parse_sqlite_db_records(raw_bytes: bytes) -> list[dict[str, Any]]:
    if not raw_bytes.startswith(b"SQLite format 3\x00"):
        raise ValueError("Geçersiz SQLite (.db) dosyası.")
    fd, tmp_name = tempfile.mkstemp(prefix="netpulse_import_", suffix=".db")
    os.close(fd)
    conn: Optional[sqlite3.Connection] = None
    try:
        Path(tmp_name).write_bytes(raw_bytes)
        conn = sqlite3.connect(tmp_name)
        conn.row_factory = sqlite3.Row
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "assets" not in tables:
            raise ValueError("SQLite veritabanında 'assets' tablosu bulunamadı.")

        asset_rows = conn.execute("SELECT * FROM assets").fetchall()
        nic_map: dict[int, list[dict[str, Any]]] = {}
        sw_map: dict[int, list[dict[str, Any]]] = {}

        if "network_interfaces" in tables:
            for r in conn.execute("SELECT * FROM network_interfaces").fetchall():
                d = dict(r)
                aid = d.pop("asset_id", None)
                d.pop("id", None)
                if isinstance(d.get("dns_servers"), str):
                    try:
                        d["dns_servers"] = json.loads(d["dns_servers"])
                    except Exception:
                        d["dns_servers"] = []
                if aid is not None:
                    nic_map.setdefault(aid, []).append(d)

        if "installed_software" in tables:
            for r in conn.execute("SELECT * FROM installed_software").fetchall():
                d = dict(r)
                aid = d.pop("asset_id", None)
                d.pop("id", None)
                if aid is not None:
                    sw_map.setdefault(aid, []).append(d)

        records: list[dict[str, Any]] = []
        for r in asset_rows:
            d = dict(r)
            old_id = d.pop("id", None)
            for json_col in (
                "open_ports",
                "port_banners",
                "disks",
                "services",
                "local_users",
                "tags",
                "ram_slots",
                "gpu_info",
                "local_admins",
                "antivirus_status",
                "printer_info",
            ):
                if isinstance(d.get(json_col), str):
                    try:
                        d[json_col] = json.loads(d[json_col])
                    except Exception:
                        pass
            d.pop("windows_product_key_encrypted", None)
            if old_id in nic_map:
                d["interfaces"] = nic_map[old_id]
            if old_id in sw_map:
                d["software"] = sw_map[old_id]
            records.append(d)
        return records
    finally:
        if conn is not None:
            conn.close()
        try:
            os.remove(tmp_name)
        except OSError:
            pass


def _upsert_imported_record(db: Session, rec: dict[str, Any], default_status: str) -> str:
    ip_raw = _clean_cell(rec.get("ip_address") or rec.get("ip"))
    if not ip_raw:
        raise ValueError("IP adresi boş.")
    ip_str = ip_raw if ip_raw.startswith("ad:") else str(ipaddress.ip_address(ip_raw))

    now = utcnow()
    asset = db.query(Asset).filter(Asset.ip_address == ip_str).first()
    is_new = asset is None
    if is_new:
        asset = Asset(ip_address=ip_str, first_seen_at=now, last_seen_at=now)
        db.add(asset)

    status_raw = (_clean_cell(rec.get("status")) or "").lower()
    if status_raw in ("online", "çevrimiçi", "cevrimici", "aktif", "up"):
        asset.status = "online"
    elif status_raw in ("offline", "çevrimdışı", "cevrimdisi", "pasif", "down"):
        asset.status = "offline"
    else:
        asset.status = default_status
    asset.last_seen_at = now

    mac_norm = normalize_mac(_clean_cell(rec.get("mac_address")))
    if mac_norm:
        asset.mac_address = mac_norm

    vendor_val = _clean_cell(rec.get("vendor")) or (lookup_vendor(mac_norm) if mac_norm else None)
    if vendor_val:
        asset.vendor = vendor_val

    ports_val = _parse_ports(rec.get("open_ports"))
    if ports_val is not None:
        asset.open_ports = ports_val

    raw_dtype = (_clean_cell(rec.get("device_type")) or "").lower()
    if raw_dtype in _ALLOWED_DEVICE_TYPES:
        asset.device_type = raw_dtype
    elif is_new or not asset.device_type or asset.device_type == "unknown":
        inferred_type, inferred_os = classify_device(
            open_ports=asset.open_ports or [],
            vendor=asset.vendor or _clean_cell(rec.get("manufacturer")),
            hostname=_clean_cell(rec.get("hostname")),
            os_name=_clean_cell(rec.get("os_name")),
        )
        asset.device_type = inferred_type
        if inferred_os and not _clean_cell(rec.get("os_name")) and not asset.os_name:
            asset.os_name = inferred_os

    for str_field in (
        "hostname",
        "fqdn",
        "os_name",
        "os_version",
        "os_arch",
        "manufacturer",
        "model",
        "serial_number",
        "bios_serial",
        "motherboard_serial",
        "cpu_model",
        "windows_product_key_masked",
        "os_license_status",
        "logged_in_user",
        "ad_distinguished_name",
        "audit_method",
        "notes",
    ):
        val = _clean_cell(rec.get(str_field))
        if val is not None:
            setattr(asset, str_field, val)

    raw_oa3x = _clean_cell(rec.get("oa3x_product_key"))
    if raw_oa3x:
        asset.windows_product_key_encrypted = get_crypto_service().encrypt(raw_oa3x)
        if not asset.windows_product_key_masked:
            asset.windows_product_key_masked = mask_product_key(raw_oa3x)

    if rec.get("cpu_cores") is not None:
        cores = _parse_int_safe(rec.get("cpu_cores"))
        if cores is not None and cores > 0:
            asset.cpu_cores = cores
    if rec.get("ram_bytes") is not None:
        rb = _parse_int_safe(rec.get("ram_bytes"))
        if rb is not None and rb > 0:
            asset.ram_bytes = rb
    if rec.get("uptime_seconds") is not None:
        up = _parse_int_safe(rec.get("uptime_seconds"))
        if up is not None and up >= 0:
            asset.uptime_seconds = up

    for json_field in (
        "port_banners",
        "disks",
        "services",
        "local_users",
        "tags",
        "ram_slots",
        "gpu_info",
        "local_admins",
        "antivirus_status",
        "printer_info",
    ):
        if rec.get(json_field) is not None and isinstance(rec[json_field], (list, dict)):
            setattr(asset, json_field, rec[json_field])

    audit_stat = _clean_cell(rec.get("last_audit_status"))
    if audit_stat in ("never", "success", "partial", "failed"):
        asset.last_audit_status = audit_stat
    elif not asset.last_audit_status or asset.last_audit_status == "never":
        asset.last_audit_status = "success" if (asset.os_name or rec.get("software")) else "never"

    if not asset.audit_method:
        asset.audit_method = "imported"

    db.flush()

    if isinstance(rec.get("interfaces"), list):
        db.query(NetworkInterface).filter(NetworkInterface.asset_id == asset.id).delete()
        for nic in rec["interfaces"]:
            if not isinstance(nic, dict):
                continue
            nic_mac = normalize_mac(_clean_cell(nic.get("mac_address")))
            db.add(
                NetworkInterface(
                    asset_id=asset.id,
                    name=str(_clean_cell(nic.get("name")) or "eth0")[:128],
                    description=_clean_cell(nic.get("description")),
                    mac_address=nic_mac,
                    ip_address=_clean_cell(nic.get("ip_address")),
                    subnet_mask=_clean_cell(nic.get("subnet_mask")),
                    gateway=_clean_cell(nic.get("gateway")),
                    speed_mbps=_parse_int_safe(nic.get("speed_mbps")),
                    admin_status=_clean_cell(nic.get("admin_status")),
                    oper_status=_clean_cell(nic.get("oper_status")),
                    is_dhcp=nic.get("is_dhcp") if isinstance(nic.get("is_dhcp"), bool) else None,
                    dns_servers=nic.get("dns_servers") if isinstance(nic.get("dns_servers"), list) else [],
                )
            )

    if isinstance(rec.get("software"), list):
        db.query(InstalledSoftware).filter(InstalledSoftware.asset_id == asset.id).delete()
        for sw in rec["software"]:
            if not isinstance(sw, dict):
                continue
            sw_name = _clean_cell(sw.get("name"))
            if not sw_name:
                continue
            db.add(
                InstalledSoftware(
                    asset_id=asset.id,
                    name=sw_name[:255],
                    version=_clean_cell(sw.get("version")),
                    publisher=_clean_cell(sw.get("publisher")),
                    install_date=_clean_cell(sw.get("install_date")),
                    size_kb=_parse_int_safe(sw.get("size_kb")),
                    source=_clean_cell(sw.get("source")) or "imported",
                )
            )
        db.flush()
        db.refresh(asset)
        get_sam_service().sync_asset_software(db, asset)

    return "imported" if is_new else "updated"


def import_assets_payload(
    db: Session,
    fmt: str = "auto",
    filename: Optional[str] = None,
    content_text: Optional[str] = None,
    content_base64: Optional[str] = None,
    default_status: str = "online",
) -> dict[str, Any]:
    """
    JSON, CSV, Excel (.xlsx) veya SQLite (.db) envanter verilerini ayrıştırarak
    programın kendi veritabanına (assets, network_interfaces, installed_software) ekler/günceller.
    """
    raw_bytes: Optional[bytes] = None
    if content_base64:
        b64_clean = content_base64.split(",", 1)[1] if content_base64.startswith("data:") and "," in content_base64 else content_base64
        raw_bytes = base64.b64decode(b64_clean)
    elif content_text is not None:
        raw_bytes = content_text.encode("utf-8")
    else:
        raise ValueError("İçe aktarılacak içerik boş.")

    detected = fmt
    if detected == "auto":
        ext = Path(filename).suffix.lower() if filename else ""
        if ext in (".xlsx", ".xlsm"):
            detected = "xlsx"
        elif ext in (".db", ".sqlite", ".sqlite3"):
            detected = "db"
        elif ext == ".json":
            detected = "json"
        elif ext == ".csv":
            detected = "csv"
        elif raw_bytes.startswith(b"SQLite format 3\x00"):
            detected = "db"
        elif raw_bytes.startswith(b"PK\x03\x04"):
            detected = "xlsx"
        else:
            probe = raw_bytes.decode("utf-8-sig", errors="ignore").lstrip()
            detected = "json" if probe.startswith("{") or probe.startswith("[") else "csv"

    records: list[dict[str, Any]]
    if detected == "xlsx":
        records = _parse_xlsx_records(raw_bytes)
    elif detected == "db":
        records = _parse_sqlite_db_records(raw_bytes)
    elif detected == "json":
        text = content_text if content_text is not None else raw_bytes.decode("utf-8-sig")
        parsed = json.loads(text)
        if isinstance(parsed, dict) and isinstance(parsed.get("assets"), list):
            records = parsed["assets"]
        elif isinstance(parsed, list):
            records = parsed
        elif isinstance(parsed, dict) and (parsed.get("ip_address") or parsed.get("ip")):
            records = [parsed]
        else:
            raise ValueError("JSON formatı bir varlık listesi veya {'assets': [...]} içermelidir.")
    elif detected == "csv":
        text = content_text if content_text is not None else raw_bytes.decode("utf-8-sig", errors="replace")
        records = _parse_csv_records(text)
    else:
        raise ValueError(f"Desteklenmeyen format: {detected}")

    imported = 0
    updated = 0
    skipped = 0
    errors: list[str] = []

    for idx, rec in enumerate(records, start=1):
        if not isinstance(rec, dict):
            skipped += 1
            errors.append(f"Satır {idx}: Geçersiz kayıt yapısı.")
            continue
        try:
            outcome = _upsert_imported_record(db, rec, default_status=default_status)
            if outcome == "imported":
                imported += 1
            else:
                updated += 1
        except Exception as exc:
            skipped += 1
            errors.append(f"Satır {idx}: {exc}")

    if imported or updated:
        db.add(
            DiscoveryAlert(
                severity="info",
                category="import",
                title=f"Veritabanına İçe Aktarıldı ({detected.upper()})",
                message=f"{imported} yeni cihaz eklendi, {updated} cihaz güncellendi.",
            )
        )

    db.commit()
    total_assets = db.query(func.count(Asset.id)).scalar() or 0
    return {
        "detected_format": detected,
        "imported": imported,
        "updated": updated,
        "skipped": skipped,
        "total_assets": total_assets,
        "errors": errors[:20],
    }


def reclassify_network_devices(db: Session) -> list[dict[str, Any]]:
    """
    Veritabanında halihazırda kayıtlı olan varlıkları yeni ağ cihazı parmak izi
    ve sınıflandırma kurallarıyla yeniden inceleyip 'Switch / Router / Firewall'
    olarak günceller.
    """
    import asyncio
    from app.scanners.discovery import get_default_gateways, probe_snmp_liveness, probe_web_ssl_banner

    gateways = get_default_gateways()
    assets = db.query(Asset).all()
    updated: list[dict[str, Any]] = []

    for asset in assets:
        old_type = asset.device_type
        # Eğer MAC adresi varsa güncel OUI tablosundan üreticiyi yenile
        if asset.mac_address:
            fresh_vendor = lookup_vendor(asset.mac_address)
            if fresh_vendor and fresh_vendor != "Locally Administered / Virtual":
                asset.vendor = fresh_vendor

        ports = asset.open_ports or []
        banners = asset.port_banners or {}

        # 1. Hızlı kural analizi (Gateway, OUI, bilinen portlar ve mevcut bannerlar)
        res = classify_device(
            open_ports=ports,
            port_banners=banners,
            vendor=asset.vendor,
            hostname=asset.hostname,
            ip_address=asset.ip_address,
            default_gateways=gateways,
            os_name=asset.os_name,
        )

        if asset.is_locked:
            continue

        web_info: dict[str, Any] = {}
        snmp_sys = None

        # 2. Eğer henüz Switch / Router / Firewall olmadıysa ve aday bir cihazsa canlı HTTP/SSL ve SNMP sorgusu yap
        if res.device_type != "Switch / Router / Firewall" and (
            old_type in ("unknown", "linux_server") or not asset.os_name or "linux" in str(asset.os_name).lower()
        ):
            web_ports = list(set(ports) & {80, 443, 8080, 8443, 4443})

            async def _run_probes():
                w_tasks = [probe_web_ssl_banner(asset.ip_address, wp, timeout_sec=0.9) for wp in web_ports]
                s_task = probe_snmp_liveness(asset.ip_address, communities=["public"], timeout_sec=0.7)
                res_all = await asyncio.gather(*w_tasks, s_task, return_exceptions=True)
                w_outs = res_all[:-1]
                s_out = res_all[-1]
                return w_outs, s_out

            try:
                loop = asyncio.get_event_loop()
                if loop.is_running():
                    import concurrent.futures
                    with concurrent.futures.ThreadPoolExecutor() as pool:
                        w_outs, s_out = pool.submit(lambda: asyncio.run(_run_probes())).result()
                else:
                    w_outs, s_out = loop.run_until_complete(_run_probes())
            except Exception:
                try:
                    w_outs, s_out = asyncio.run(_run_probes())
                except Exception:
                    w_outs, s_out = [], None

            for wp, wo in zip(web_ports, w_outs):
                if isinstance(wo, dict) and wo:
                    web_info[str(wp)] = wo

            if isinstance(s_out, tuple) and s_out[0]:
                snmp_sys = s_out[1]

            if web_info or snmp_sys:
                res = classify_device(
                    open_ports=ports,
                    port_banners=banners,
                    vendor=asset.vendor,
                    hostname=asset.hostname,
                    snmp_sys_descr=snmp_sys,
                    ip_address=asset.ip_address,
                    default_gateways=gateways,
                    web_fingerprint=web_info,
                )

        device_changed = False
        if res.device_type == "Switch / Router / Firewall" or (
            res.device_type != old_type and old_type in ("unknown", "linux_server")
        ):
            asset.device_type = res.device_type
            if res.inferred_os and (not asset.os_name or asset.os_name == "Linux / Unix"):
                asset.os_name = res.inferred_os
            if res.model and not asset.model:
                asset.model = res.model
            if res.vendor and not asset.vendor:
                asset.vendor = res.vendor
            device_changed = True

        # Ağ veya NAS cihazı ise ve üzerinde bayat PC adı kalmışsa (Örn: FATMA-DELLPRO, ehrlich):
        if (
            asset.device_type in ("Switch / Router / Firewall", "storage", "NAS / Depolama")
            or _is_network_storage_vendor(asset.vendor)
        ):
            if not asset.hostname or _is_pc_hostname_pattern(asset.hostname):
                w_title, w_cn = extract_web_details(web_info)
                clean_name = determine_device_hostname(
                    device_type=asset.device_type,
                    ip_address=asset.ip_address,
                    vendor=asset.vendor,
                    snmp_sys_name=snmp_sys,
                    web_title=w_title,
                    ssl_cn=w_cn,
                    fcrdns_hostname=None,
                    existing_hostname=None,
                    is_locked=False,
                )
                if clean_name and clean_name != asset.hostname:
                    asset.hostname = clean_name
                    device_changed = True

        if device_changed:
            updated.append({
                "id": asset.id,
                "ip_address": asset.ip_address,
                "old_device_type": old_type,
                "new_device_type": asset.device_type,
                "hostname": asset.hostname,
                "vendor": asset.vendor,
                "model": asset.model,
                "os_name": asset.os_name,
            })

    if updated:
        db.commit()

    return updated



