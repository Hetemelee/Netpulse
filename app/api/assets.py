from datetime import datetime, timezone
from typing import Any, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.config import get_settings, get_sqlite_db_path
from app.database import get_db
from app.models.active_directory import ADOrganizationalUnit
from app.models.asset import Asset, DiscoveryAlert
from app.models.snapshot import AssetChangeLog, AssetSnapshot
from app.scanners.classifier import classify_device
from app.scanners.collector_manager import get_collector_manager
from app.scanners.discovery import discover_host
from app.schemas.asset import (
    AssetDetailOut,
    AssetImportIn,
    AssetImportOut,
    AssetSummaryOut,
    AssetUpdateIn,
    DiscoveryAlertOut,
)
from app.schemas.snapshot import AssetChangeLogOut, AssetSnapshotOut
from app.services.credential_matcher import resolve_credentials_for_ip
from app.services.inventory_service import (
    create_sqlite_backup_bytes,
    export_assets_csv,
    export_assets_json,
    export_assets_xlsx,
    import_assets_payload,
    upsert_discovered_asset,
)

router = APIRouter(prefix="/api/assets", tags=["Assets"])


def _to_summary(asset: Asset) -> AssetSummaryOut:
    return AssetSummaryOut(
        id=asset.id,
        ip_address=asset.ip_address,
        hostname=asset.hostname,
        fqdn=asset.fqdn,
        mac_address=asset.mac_address,
        vendor=asset.vendor,
        device_type=asset.device_type,
        os_name=asset.os_name,
        os_version=asset.os_version,
        manufacturer=asset.manufacturer,
        model=asset.model,
        cpu_model=asset.cpu_model,
        cpu_cores=asset.cpu_cores,
        ram_bytes=asset.ram_bytes,
        status=asset.status,
        latency_ms=asset.latency_ms,
        open_ports=asset.open_ports or [],
        audit_method=asset.audit_method,
        last_audit_status=asset.last_audit_status,
        last_audit_error=asset.last_audit_error,
        last_seen_at=asset.last_seen_at,
        last_audited_at=asset.last_audited_at,
        software_count=len(asset.software or []),
        interface_count=len(asset.interfaces or []),
        ad_ou_id=asset.ad_ou_id,
        ad_ou_path=asset.ad_ou.canonical_path if asset.ad_ou else None,
        logged_in_user=asset.logged_in_user,
        os_license_status=asset.os_license_status,
        is_locked=bool(asset.is_locked),
    )


def _filtered_query(
    db: Session,
    q: Optional[str],
    status: Optional[str],
    device_type: Optional[str],
    vendor: Optional[str],
    ad_ou_id: Optional[int] = None,
):
    query = db.query(Asset)
    if q:
        like = f"%{q.strip()}%"
        query = query.filter(
            or_(
                Asset.ip_address.ilike(like),
                Asset.hostname.ilike(like),
                Asset.fqdn.ilike(like),
                Asset.mac_address.ilike(like),
                Asset.vendor.ilike(like),
                Asset.os_name.ilike(like),
                Asset.model.ilike(like),
                Asset.logged_in_user.ilike(like),
                Asset.serial_number.ilike(like),
                Asset.bios_serial.ilike(like),
            )
        )
    if status and status != "all":
        query = query.filter(Asset.status == status)
    if device_type and device_type != "all":
        if device_type in ("network_device", "Switch / Router / Firewall"):
            query = query.filter(Asset.device_type.in_(["network_device", "Switch / Router / Firewall"]))
        else:
            query = query.filter(Asset.device_type == device_type)
    if vendor and vendor != "all":
        query = query.filter(Asset.vendor.ilike(f"%{vendor}%"))
    if ad_ou_id is not None:
        selected_ou = db.query(ADOrganizationalUnit).filter(ADOrganizationalUnit.id == ad_ou_id).first()
        if selected_ou:
            child_ou_ids = [
                row[0]
                for row in db.query(ADOrganizationalUnit.id)
                .filter(
                    or_(
                        ADOrganizationalUnit.id == selected_ou.id,
                        ADOrganizationalUnit.canonical_path.like(f"{selected_ou.canonical_path}/%"),
                    )
                )
                .all()
            ]
            query = query.filter(Asset.ad_ou_id.in_(child_ou_ids))
        else:
            query = query.filter(Asset.ad_ou_id == ad_ou_id)
    return query.order_by(Asset.last_seen_at.desc())


@router.get("", response_model=list[AssetSummaryOut])
def list_assets(
    q: Optional[str] = Query(default=None, description="IP, hostname, MAC, OS, kullanıcı veya üretici araması"),
    status: Optional[str] = Query(default=None, description="online, offline veya all"),
    device_type: Optional[str] = Query(default=None, description="Cihaz tipi filtresi"),
    vendor: Optional[str] = Query(default=None, description="Üretici filtresi"),
    ad_ou_id: Optional[int] = Query(default=None, description="Active Directory OU ID filtresi"),
    limit: int = Query(default=250, ge=1, le=2000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    assets = _filtered_query(db, q, status, device_type, vendor, ad_ou_id).offset(offset).limit(limit).all()
    return [_to_summary(a) for a in assets]


@router.get("/export")
def export_assets(
    format: str = Query(default="xlsx", pattern="^(csv|xlsx)$"),
    q: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    device_type: Optional[str] = Query(default=None),
    vendor: Optional[str] = Query(default=None),
    ad_ou_id: Optional[int] = Query(default=None),
    db: Session = Depends(get_db),
):
    """Filtrelenmiş envanter listesini Excel (.xlsx) veya CSV formatında dışa aktarır."""
    assets = _filtered_query(db, q, status, device_type, vendor, ad_ou_id).all()
    if format == "csv":
        content = export_assets_csv(assets)
        return Response(
            content=content,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="itam-envanter.csv"'},
        )

    content = export_assets_xlsx(assets)
    return Response(
        content=content,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": 'attachment; filename="itam-envanter.xlsx"'},
    )


@router.get("/backup")
def backup_assets_json(
    q: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    device_type: Optional[str] = Query(default=None),
    vendor: Optional[str] = Query(default=None),
    ad_ou_id: Optional[int] = Query(default=None),
    db: Session = Depends(get_db),
):
    """Tüm varlık, ağ arayüzü ve yazılım verilerini tam JSON yedeği olarak indirir."""
    assets = _filtered_query(db, q, status, device_type, vendor, ad_ou_id).all()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    content = export_assets_json(assets)
    return Response(
        content=content,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="netpulse-itam-yedek-{stamp}.json"'},
    )


@router.get("/db-backup")
def backup_sqlite_database():
    """Programın kendi taşınabilir SQLite veritabanı dosyasının (.db) tutarlı anlık yedeğini indirir."""
    db_path = get_sqlite_db_path()
    if not db_path or not db_path.exists():
        raise HTTPException(status_code=400, detail="Yerel SQLite veritabanı dosyası bulunamadı.")
    content = create_sqlite_backup_bytes(db_path)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    return Response(
        content=content,
        media_type="application/x-sqlite3",
        headers={"Content-Disposition": f'attachment; filename="netpulse-itam-{stamp}.db"'},
    )


@router.post("/import", response_model=AssetImportOut)
def import_assets(payload: AssetImportIn, db: Session = Depends(get_db)):
    """
    CSV, Excel (.xlsx), JSON veya SQLite (.db) dosyasındaki varlık verilerini
    programın kendi veritabanına ekler/günceller.
    """
    try:
        return import_assets_payload(
            db=db,
            fmt=payload.format,
            filename=payload.filename,
            content_text=payload.content_text,
            content_base64=payload.content_base64,
            default_status=payload.default_status,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"İçe aktarma hatası: {exc}") from exc


@router.get("/alerts", response_model=list[DiscoveryAlertOut])
def list_alerts(limit: int = Query(default=30, ge=1, le=200), db: Session = Depends(get_db)):
    return db.query(DiscoveryAlert).order_by(DiscoveryAlert.created_at.desc()).limit(limit).all()


@router.post("/alerts/{alert_id}/ack", response_model=DiscoveryAlertOut)
def acknowledge_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = db.query(DiscoveryAlert).filter(DiscoveryAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Uyarı bulunamadı.")
    alert.is_acknowledged = True
    db.commit()
    db.refresh(alert)
    return alert


@router.get("/{asset_id}", response_model=AssetDetailOut)
def get_asset_detail(asset_id: int, db: Session = Depends(get_db)):
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Varlık bulunamadı.")
    summary = _to_summary(asset)
    return AssetDetailOut(
        **summary.model_dump(),
        os_arch=asset.os_arch,
        serial_number=asset.serial_number,
        bios_serial=asset.bios_serial,
        motherboard_serial=asset.motherboard_serial,
        ram_slots=asset.ram_slots or [],
        gpu_info=asset.gpu_info or [],
        windows_product_key_masked=asset.windows_product_key_masked,
        local_admins=asset.local_admins or [],
        antivirus_status=asset.antivirus_status or {},
        printer_info=asset.printer_info or {},
        ad_domain_id=asset.ad_domain_id,
        ad_distinguished_name=asset.ad_distinguished_name,
        ad_last_logon=asset.ad_last_logon,
        last_snapshot_at=asset.last_snapshot_at,
        uptime_seconds=asset.uptime_seconds,
        port_banners=asset.port_banners or {},
        disks=asset.disks or [],
        services=asset.services or [],
        local_users=asset.local_users or [],
        tags=asset.tags or [],
        notes=asset.notes,
        first_seen_at=asset.first_seen_at,
        interfaces=asset.interfaces or [],
        software=asset.software or [],
    )


@router.get("/{asset_id}/snapshots", response_model=list[AssetSnapshotOut])
def get_asset_snapshots(
    asset_id: int,
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Varlık bulunamadı.")
    return (
        db.query(AssetSnapshot)
        .filter(AssetSnapshot.asset_id == asset_id)
        .order_by(AssetSnapshot.id.desc())
        .limit(limit)
        .all()
    )


@router.get("/{asset_id}/changes", response_model=list[AssetChangeLogOut])
def get_asset_changes(
    asset_id: int,
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Varlık bulunamadı.")
    logs = (
        db.query(AssetChangeLog)
        .filter(AssetChangeLog.asset_id == asset_id)
        .order_by(AssetChangeLog.detected_at.desc(), AssetChangeLog.id.desc())
        .limit(limit)
        .all()
    )
    return [
        AssetChangeLogOut(
            id=l.id,
            asset_id=l.asset_id,
            asset_hostname=asset.hostname,
            asset_ip=asset.ip_address,
            snapshot_id=l.snapshot_id,
            previous_snapshot_id=l.previous_snapshot_id,
            category=l.category,
            change_type=l.change_type,
            severity=l.severity,
            field_name=l.field_name,
            old_value=l.old_value,
            new_value=l.new_value,
            summary=l.summary,
            details=l.details or {},
            is_acknowledged=l.is_acknowledged,
            detected_at=l.detected_at,
        )
        for l in logs
    ]


@router.post("/{asset_id}/collect")
async def collect_single_asset(asset_id: int, db: Session = Depends(get_db)):
    """Seçili cihazı çoklu protokol CollectorManager üzerinden anında yeniden denetler."""
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Varlık bulunamadı.")
    target_ip = asset.ip_address
    if target_ip.startswith("ad:"):
        raise HTTPException(status_code=400, detail="Bu AD kaydının henüz çözümlenmiş bir IPv4 adresi yok.")

    settings = get_settings()
    disc = await discover_host(target_ip, enable_ping=True, enable_arp=True, enable_port_scan=True)
    open_ports = disc.open_ports if disc.is_alive else (asset.open_ports or [])
    device_type, inferred_os = classify_device(
        open_ports=open_ports,
        port_banners=disc.port_banners or asset.port_banners,
        vendor=disc.vendor or asset.vendor,
        hostname=disc.hostname or asset.hostname,
        os_name=asset.os_name,
    )
    creds = resolve_credentials_for_ip(db, target_ip)
    collector = get_collector_manager()
    outcome = await collector.collect(
        ip=target_ip,
        open_ports=open_ports,
        device_type=device_type,
        creds=creds,
        timeout_sec=settings.audit_timeout_sec,
    )

    updated = upsert_discovered_asset(
        db=db,
        ip_address=target_ip,
        discovery_data={
            "status": "online" if disc.is_alive or outcome.audit_data else "offline",
            "latency_ms": disc.latency_ms,
            "hostname": disc.hostname or asset.hostname,
            "fqdn": disc.fqdn or asset.fqdn,
            "mac_address": disc.mac_address or asset.mac_address,
            "vendor": disc.vendor or asset.vendor,
            "open_ports": open_ports,
            "port_banners": disc.port_banners or asset.port_banners,
            "device_type": device_type,
            "os_name": inferred_os,
        },
        audit_data=outcome.audit_data,
        audit_error=outcome.audit_error,
        trigger_source="manual_collect",
    )

    return {
        "asset_id": updated.id,
        "status": updated.status,
        "audit_status": updated.last_audit_status,
        "method_used": outcome.method_used,
        "audit_error": outcome.audit_error,
        "attempts": [
            {"protocol": a.protocol, "credential_name": a.credential_name, "success": a.success, "error": a.error}
            for a in outcome.attempts
        ],
    }


@router.patch("/{asset_id}", response_model=AssetSummaryOut)
def update_asset(asset_id: int, payload: AssetUpdateIn, db: Session = Depends(get_db)):
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Varlık bulunamadı.")
    for field, val in payload.model_dump(exclude_unset=True).items():
        setattr(asset, field, val)
    db.commit()
    db.refresh(asset)
    return _to_summary(asset)


@router.delete("/{asset_id}", status_code=204)
def delete_asset(asset_id: int, db: Session = Depends(get_db)):
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Varlık bulunamadı.")
    db.delete(asset)
    db.commit()
    return Response(status_code=204)


class BatchDeleteIn(BaseModel):
    asset_ids: list[int]


@router.post("/batch-delete")
def batch_delete_assets(payload: BatchDeleteIn, db: Session = Depends(get_db)):
    """Seçilen birden fazla varlığı kalıcı olarak siler."""
    if not payload.asset_ids:
        return {"deleted_count": 0}
    assets = db.query(Asset).filter(Asset.id.in_(payload.asset_ids)).all()
    count = len(assets)
    for a in assets:
        db.delete(a)
    db.commit()
    return {"status": "ok", "deleted_count": count}


@router.post("/reclassify")
def reclassify_assets_endpoint(db: Session = Depends(get_db)):
    """Tüm varlıkları yeni ağ cihazı ve parmak izi kurallarıyla yeniden sınıflandırır."""
    from app.services.inventory_service import reclassify_network_devices

    updated = reclassify_network_devices(db)
    return {"status": "ok", "updated_count": len(updated), "updated": updated}

