import asyncio
import socket
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.active_directory import ADDomainConfig, ADOrganizationalUnit, ScanQueueItem
from app.models.asset import Asset, DiscoveryAlert
from app.scanners.classifier import classify_device
from app.services.crypto import get_crypto_service


AD_ACTIVE_COMPUTERS_FILTER = (
    "(&(objectClass=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
)
AD_COMPUTER_ATTRIBUTES = [
    "cn",
    "dNSHostName",
    "operatingSystem",
    "operatingSystemVersion",
    "distinguishedName",
    "lastLogonTimestamp",
    "description",
]


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _is_protected_network_or_storage_asset(asset: Optional[Asset]) -> bool:
    """Varlık bir Firewall, Switch, Router, NAS veya kilitli bir varlık mı kontrol eder."""
    if not asset:
        return False
    if bool(getattr(asset, "is_locked", False)):
        return True
    if asset.device_type in ("Switch / Router / Firewall", "storage", "NAS / Depolama", "printer"):
        return True
    vendor = (asset.vendor or "").lower()
    net_storage_keywords = (
        "synology", "qnap", "asustor", "watchguard", "fortinet", "fortigate",
        "cisco", "ruijie", "mikrotik", "ubiquiti", "aruba", "juniper",
        "zyxel", "draytek", "pfsense", "opnsense"
    )
    return any(k in vendor for k in net_storage_keywords)


def filetime_to_datetime(value: Any) -> Optional[datetime]:
    """Windows AD FILETIME (1601-01-01'den itibaren 100ns tick) değerini UTC datetime'a çevirir."""
    if value is None or value == "" or value == 0:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    try:
        ticks = int(value)
        if ticks <= 0 or ticks >= 9223372036854775807:
            return None
        return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ticks // 10)
    except (ValueError, TypeError, OverflowError):
        return None


def parse_ou_chain(distinguished_name: str, domain_fqdn: str) -> list[dict[str, Any]]:
    """
    Bir bilgisayar DN'inden (`CN=PC1,OU=Finans,OU=Merkez,DC=corp,DC=local`)
    kökten yaprağa doğru hiyerarşik OU düğümlerini çıkarır.
    """
    from ldap3.utils.dn import parse_dn  # type: ignore

    if not distinguished_name:
        return []

    parts = parse_dn(distinguished_name)
    # İlk eleman bilgisayar nesnesinin kendi CN'i (skip), DC bileşenlerini kök suffix olarak ayır
    dc_parts = [f"{attr}={val}" for attr, val, _ in parts if attr.upper() == "DC"]
    dc_suffix = ",".join(dc_parts)

    ou_segments: list[tuple[str, str]] = []
    # İlk CN bilgisayarın kendisi; kalan OU= veya container CN= (örn. CN=Computers) düğümlerini al
    for idx, (attr, val, _) in enumerate(parts):
        attr_u = attr.upper()
        if idx == 0 and attr_u == "CN":
            continue
        if attr_u == "DC":
            continue
        if attr_u in ("OU", "CN"):
            ou_segments.append((attr_u, val))

    # Kökten alt dallara doğru sırala
    ou_segments.reverse()

    chain: list[dict[str, Any]] = []
    running_rdns: list[str] = []
    running_path: list[str] = [domain_fqdn]
    for depth, (attr_u, val) in enumerate(ou_segments):
        running_rdns.insert(0, f"{attr_u}={val}")
        running_path.append(val)
        dn_str = ",".join(running_rdns + ([dc_suffix] if dc_suffix else []))
        chain.append({
            "name": val,
            "distinguished_name": dn_str,
            "canonical_path": "/".join(running_path),
            "depth": depth,
        })
    return chain


def _ldap_query_computers_sync(
    dc_host: str,
    port: int,
    use_ssl: bool,
    base_dn: str,
    bind_username: str,
    bind_password: str,
    timeout_sec: int = 12,
) -> list[dict[str, Any]]:
    """ldap3 ile Domain Controller'dan aktif bilgisayar nesnelerini sayfalı (paged) sorgular."""
    import ldap3  # type: ignore
    from ldap3.core.exceptions import LDAPBindError, LDAPException  # type: ignore

    server = ldap3.Server(
        dc_host,
        port=port,
        use_ssl=use_ssl,
        connect_timeout=timeout_sec,
        get_info=ldap3.NONE,
    )
    try:
        conn = ldap3.Connection(
            server,
            user=bind_username,
            password=bind_password,
            authentication=ldap3.SIMPLE,
            auto_bind=True,
            receive_timeout=timeout_sec,
        )
    except LDAPBindError as exc:
        raise PermissionError(f"AD LDAP kimlik doğrulama hatası ({bind_username}): {exc}") from exc
    except LDAPException as exc:
        raise ConnectionError(f"AD Domain Controller bağlantı hatası ({dc_host}:{port}): {exc}") from exc

    records: list[dict[str, Any]] = []
    try:
        entries = conn.extend.standard.paged_search(
            search_base=base_dn,
            search_filter=AD_ACTIVE_COMPUTERS_FILTER,
            search_scope=ldap3.SUBTREE,
            attributes=AD_COMPUTER_ATTRIBUTES,
            paged_size=500,
            generator=True,
        )
        for entry in entries:
            if entry.get("type") != "searchResEntry":
                continue
            attrs = entry.get("attributes") or {}

            def _first(v: Any) -> Any:
                if isinstance(v, list):
                    return v[0] if v else None
                return v

            records.append({
                "cn": _first(attrs.get("cn")),
                "dNSHostName": _first(attrs.get("dNSHostName")),
                "operatingSystem": _first(attrs.get("operatingSystem")),
                "operatingSystemVersion": _first(attrs.get("operatingSystemVersion")),
                "distinguishedName": entry.get("dn") or _first(attrs.get("distinguishedName")),
                "lastLogonTimestamp": _first(attrs.get("lastLogonTimestamp")),
                "description": _first(attrs.get("description")),
            })
    finally:
        try:
            conn.unbind()
        except Exception:
            pass
    return records


def _resolve_dns_ipv4_sync(fqdn_or_host: Optional[str]) -> Optional[str]:
    if not fqdn_or_host:
        return None
    try:
        ip = socket.gethostbyname(fqdn_or_host.strip())
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    return None


class ADSyncService:
    """Active Directory LDAP sorgusu, OU ağaç hiyerarşisi koruması ve tarama kuyruğu entegrasyonu."""

    def _ensure_ou_hierarchy(
        self,
        db: Session,
        domain: ADDomainConfig,
        distinguished_name: Optional[str],
    ) -> Optional[ADOrganizationalUnit]:
        if not distinguished_name:
            return None
        nodes = parse_ou_chain(distinguished_name, domain.domain_fqdn)
        parent_id: Optional[int] = None
        leaf_ou: Optional[ADOrganizationalUnit] = None

        for node in nodes:
            ou = (
                db.query(ADOrganizationalUnit)
                .filter(ADOrganizationalUnit.distinguished_name == node["distinguished_name"])
                .first()
            )
            if not ou:
                ou = ADOrganizationalUnit(
                    domain_id=domain.id,
                    parent_id=parent_id,
                    name=node["name"][:255],
                    distinguished_name=node["distinguished_name"][:512],
                    canonical_path=node["canonical_path"][:512],
                    depth=node["depth"],
                )
                db.add(ou)
                db.flush()
            else:
                ou.domain_id = domain.id
                ou.parent_id = parent_id
                ou.name = node["name"][:255]
                ou.canonical_path = node["canonical_path"][:512]
                ou.depth = node["depth"]
            parent_id = ou.id
            leaf_ou = ou
        return leaf_ou

    def ingest_computer_records(
        self,
        db: Session,
        domain: ADDomainConfig,
        records: list[dict[str, Any]],
        resolve_dns: bool = False,
    ) -> dict[str, Any]:
        """
        LDAP bilgisayar kayıtlarını ADOrganizationalUnit ağacıyla birlikte
        assets ve scan_queue tablolarına işler (test edilebilir çekirdek senkronizasyon mantığı).
        """
        now = utcnow()
        created_assets = 0
        updated_assets = 0
        queued_scans = 0

        for rec in records:
            cn = (rec.get("cn") or "").strip()
            dns_host = (rec.get("dNSHostName") or "").strip() or None
            dn = (rec.get("distinguishedName") or "").strip() or None
            os_name = (rec.get("operatingSystem") or "").strip() or None
            os_ver = (rec.get("operatingSystemVersion") or "").strip() or None
            last_logon = filetime_to_datetime(rec.get("lastLogonTimestamp"))
            explicit_ip = (rec.get("ip_address") or "").strip() or None

            if not cn and not dns_host:
                continue

            leaf_ou = self._ensure_ou_hierarchy(db, domain, dn)

            resolved_ip = explicit_ip or (_resolve_dns_ipv4_sync(dns_host or cn) if resolve_dns else None)

            # Mevcut varlığı bul (IP -> DN -> FQDN -> Hostname sırasıyla)
            asset: Optional[Asset] = None
            if resolved_ip:
                cand = db.query(Asset).filter(Asset.ip_address == resolved_ip).first()
                if cand:
                    if _is_protected_network_or_storage_asset(cand):
                        # IP adresi Switch/Firewall/NAS veya kilitli bir varlığa ait!
                        # AD bilgisayarı bu ağ cihazı ile birleştirilemez; AD kaydı için IP geçersiz sayılır.
                        resolved_ip = None
                    else:
                        asset = cand
            if not asset and dn:
                cand_dn = db.query(Asset).filter(Asset.ad_distinguished_name == dn).first()
                if not _is_protected_network_or_storage_asset(cand_dn):
                    asset = cand_dn
            if not asset and dns_host:
                cand_fqdn = db.query(Asset).filter(func.lower(Asset.fqdn) == dns_host.lower()).first()
                if not _is_protected_network_or_storage_asset(cand_fqdn):
                    asset = cand_fqdn
            if not asset and cn:
                cand_cn = db.query(Asset).filter(func.lower(Asset.hostname) == cn.lower()).first()
                if not _is_protected_network_or_storage_asset(cand_cn):
                    asset = cand_cn

            inferred_type, _ = classify_device(
                open_ports=[],
                hostname=cn,
                os_name=os_name,
            )
            if inferred_type == "unknown":
                inferred_type = "windows_server" if (os_name and "server" in os_name.lower()) else "windows_pc"

            is_new = asset is None
            if is_new:
                fallback_ip = resolved_ip or f"ad:{(cn or dns_host or 'host').lower()}"[:45]
                # Olası fallback_ip çakışmasını engelle
                if not resolved_ip and db.query(Asset).filter(Asset.ip_address == fallback_ip).first():
                    fallback_ip = f"ad:{(cn or 'host').lower()}-{abs(hash(dn or cn)) % 9999}"[:45]
                asset = Asset(
                    ip_address=fallback_ip,
                    hostname=cn or (dns_host.split(".")[0] if dns_host else None),
                    fqdn=dns_host,
                    device_type=inferred_type,
                    os_name=os_name,
                    os_version=os_ver,
                    status="offline" if not resolved_ip else "online",
                    audit_method="ad_ldap",
                    last_audit_status="pending",
                    first_seen_at=now,
                    last_seen_at=last_logon or now,
                )
                db.add(asset)
                created_assets += 1
            else:
                is_locked = bool(getattr(asset, "is_locked", False))
                is_net = _is_protected_network_or_storage_asset(asset)

                if resolved_ip and asset.ip_address.startswith("ad:"):
                    conflict = db.query(Asset).filter(Asset.ip_address == resolved_ip, Asset.id != asset.id).first()
                    if not conflict or not _is_protected_network_or_storage_asset(conflict):
                        asset.ip_address = resolved_ip
                if not is_locked and not is_net:
                    if cn:
                        asset.hostname = cn
                    if dns_host:
                        asset.fqdn = dns_host
                    if os_name:
                        asset.os_name = os_name
                    if os_ver:
                        asset.os_version = os_ver
                    if asset.device_type == "unknown":
                        asset.device_type = inferred_type
                updated_assets += 1

            asset.ad_domain_id = domain.id
            asset.ad_ou_id = leaf_ou.id if leaf_ou else None
            asset.ad_distinguished_name = dn
            asset.ad_last_logon = last_logon
            if rec.get("description") and not asset.notes:
                asset.notes = str(rec["description"])[:500]
            db.flush()

            # Tarama Kuyruğuna (scan_queue) ekle
            if domain.auto_enqueue_scans:
                existing_q = (
                    db.query(ScanQueueItem)
                    .filter(
                        ScanQueueItem.asset_id == asset.id,
                        ScanQueueItem.status.in_(("pending", "processing")),
                    )
                    .first()
                )
                if not existing_q:
                    target_host = resolved_ip or dns_host or cn or asset.ip_address
                    db.add(
                        ScanQueueItem(
                            asset_id=asset.id,
                            domain_id=domain.id,
                            target_host=target_host,
                            ip_address=resolved_ip if resolved_ip else (None if asset.ip_address.startswith("ad:") else asset.ip_address),
                            hostname=cn,
                            source="ad_sync",
                            priority=20 if "server" in inferred_type else 50,
                            status="pending",
                            scheduled_at=now,
                        )
                    )
                    queued_scans += 1

        # Tüm OU düğümlerinin asset_count değerini güncelle
        ous = db.query(ADOrganizationalUnit).filter(ADOrganizationalUnit.domain_id == domain.id).all()
        for ou in ous:
            ou.asset_count = (
                db.query(func.count(Asset.id)).filter(Asset.ad_ou_id == ou.id).scalar() or 0
            )

        domain.last_sync_at = now
        domain.last_sync_status = "success"
        domain.last_sync_summary = (
            f"{len(records)} AD bilgisayarı bulundu: {created_assets} yeni, {updated_assets} güncellendi, "
            f"{queued_scans} kuyruğa eklendi."
        )

        db.add(
            DiscoveryAlert(
                severity="info",
                category="ad_sync",
                title=f"AD Senkronizasyonu Tamamlandı: {domain.domain_fqdn}",
                message=domain.last_sync_summary,
            )
        )
        db.commit()

        return {
            "domain_id": domain.id,
            "domain_fqdn": domain.domain_fqdn,
            "discovered_computers": len(records),
            "created_assets": created_assets,
            "updated_assets": updated_assets,
            "ou_count": len(ous),
            "queued_scans": queued_scans,
            "sync_status": "success",
            "message": domain.last_sync_summary,
        }

    async def sync_domain(
        self,
        db: Session,
        domain_id: int,
        timeout_sec: int = 12,
        resolve_dns: bool = True,
    ) -> dict[str, Any]:
        """Veritabanındaki şifreli AD konfigürasyonuyla Domain Controller'ı sorgular."""
        domain = db.query(ADDomainConfig).filter(ADDomainConfig.id == domain_id).first()
        if not domain:
            raise ValueError("AD Domain yapılandırması bulunamadı.")

        crypto = get_crypto_service()
        bind_password = crypto.decrypt(domain.bind_password_encrypted) or ""

        domain.last_sync_status = "running"
        db.commit()

        try:
            records = await asyncio.wait_for(
                asyncio.to_thread(
                    _ldap_query_computers_sync,
                    domain.dc_host,
                    domain.port,
                    domain.use_ssl,
                    domain.base_dn,
                    domain.bind_username,
                    bind_password,
                    timeout_sec,
                ),
                timeout=timeout_sec + 5,
            )
        except Exception as exc:
            domain.last_sync_at = utcnow()
            domain.last_sync_status = "failed"
            domain.last_sync_summary = str(exc)[:500]
            db.commit()
            raise

        # DNS çözümlemesini bloklamadan thread havuzunda gerçekleştir
        if resolve_dns:
            async def _enrich_ip(rec: dict[str, Any]) -> dict[str, Any]:
                if not rec.get("ip_address"):
                    ip = await asyncio.to_thread(_resolve_dns_ipv4_sync, rec.get("dNSHostName") or rec.get("cn"))
                    if ip:
                        rec["ip_address"] = ip
                return rec

            sem = asyncio.Semaphore(16)

            async def _bounded(r: dict[str, Any]) -> dict[str, Any]:
                async with sem:
                    return await _enrich_ip(r)

            records = await asyncio.gather(*(_bounded(r) for r in records))

        return self.ingest_computer_records(db=db, domain=domain, records=list(records), resolve_dns=False)

    async def process_scan_queue(self, db: Session, max_items: int = 25) -> dict[str, Any]:
        """Bekleyen scan_queue hedeflerini CollectorManager ile tarayıp sonuçlandırır."""
        from app.config import get_settings
        from app.scanners.collector_manager import get_collector_manager
        from app.scanners.discovery import discover_host
        from app.services.credential_matcher import resolve_credentials_for_ip
        from app.services.inventory_service import upsert_discovered_asset

        settings = get_settings()
        collector = get_collector_manager()
        pending = (
            db.query(ScanQueueItem)
            .filter(ScanQueueItem.status == "pending")
            .order_by(ScanQueueItem.priority.asc(), ScanQueueItem.id.asc())
            .limit(max_items)
            .all()
        )

        processed = 0
        succeeded = 0
        failed = 0

        for item in pending:
            item.status = "processing"
            item.started_at = utcnow()
            item.attempts += 1
            db.commit()

            try:
                target_ip = item.ip_address
                if not target_ip:
                    target_ip = await asyncio.to_thread(_resolve_dns_ipv4_sync, item.target_host)
                if not target_ip:
                    raise ConnectionError(f"DNS üzerinden IP çözülemedi: {item.target_host}")

                item.ip_address = target_ip
                disc = await discover_host(target_ip, enable_arp=True, enable_port_scan=True)
                if not disc.is_alive:
                    raise TimeoutError(f"Hedef erişilemiyor ({target_ip})")

                device_type, inferred_os = classify_device(
                    open_ports=disc.open_ports,
                    port_banners=disc.port_banners,
                    vendor=disc.vendor,
                    hostname=disc.hostname or item.hostname,
                )
                creds = resolve_credentials_for_ip(db, target_ip)
                outcome = await collector.collect(
                    ip=target_ip,
                    open_ports=disc.open_ports,
                    device_type=device_type,
                    creds=creds,
                    timeout_sec=settings.audit_timeout_sec,
                )

                upsert_discovered_asset(
                    db=db,
                    ip_address=target_ip,
                    discovery_data={
                        "status": "online",
                        "latency_ms": disc.latency_ms,
                        "hostname": disc.hostname or item.hostname,
                        "fqdn": disc.fqdn,
                        "mac_address": disc.mac_address,
                        "vendor": disc.vendor,
                        "open_ports": disc.open_ports,
                        "port_banners": disc.port_banners,
                        "device_type": device_type,
                        "os_name": inferred_os,
                    },
                    audit_data=outcome.audit_data,
                    audit_error=outcome.audit_error,
                )
                item.status = "completed" if outcome.audit_data else "failed"
                item.last_error = outcome.audit_error
                item.completed_at = utcnow()
                if outcome.audit_data:
                    succeeded += 1
                else:
                    failed += 1
            except Exception as exc:
                item.status = "failed"
                item.last_error = str(exc)[:500]
                item.completed_at = utcnow()
                failed += 1

            processed += 1
            db.commit()

        return {
            "processed": processed,
            "succeeded": succeeded,
            "failed": failed,
        }


_ad_sync_service = ADSyncService()


def get_ad_sync_service() -> ADSyncService:
    return _ad_sync_service
