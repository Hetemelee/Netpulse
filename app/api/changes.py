from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.asset import Asset
from app.models.snapshot import AssetChangeLog, AssetSnapshot
from app.schemas.snapshot import AssetChangeLogOut, AssetSnapshotOut

router = APIRouter(prefix="/api", tags=["Snapshots & Change Logs"])


@router.get("/changes", response_model=list[AssetChangeLogOut])
def list_change_logs(
    asset_id: Optional[int] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    change_type: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    acknowledged: Optional[bool] = Query(default=None),
    limit: int = Query(default=120, ge=1, le=500),
    db: Session = Depends(get_db),
):
    query = db.query(AssetChangeLog, Asset.hostname, Asset.ip_address).join(
        Asset, Asset.id == AssetChangeLog.asset_id
    )
    if asset_id is not None:
        query = query.filter(AssetChangeLog.asset_id == asset_id)
    if severity and severity != "all":
        query = query.filter(AssetChangeLog.severity == severity.upper())
    if change_type and change_type != "all":
        query = query.filter(AssetChangeLog.change_type == change_type.upper())
    if category and category != "all":
        query = query.filter(AssetChangeLog.category == category.lower())
    if acknowledged is not None:
        query = query.filter(AssetChangeLog.is_acknowledged.is_(acknowledged))

    rows = (
        query.order_by(AssetChangeLog.detected_at.desc(), AssetChangeLog.id.desc())
        .limit(limit)
        .all()
    )
    return [
        AssetChangeLogOut(
            id=log.id,
            asset_id=log.asset_id,
            asset_hostname=hostname,
            asset_ip=ip_addr,
            snapshot_id=log.snapshot_id,
            previous_snapshot_id=log.previous_snapshot_id,
            category=log.category,
            change_type=log.change_type,
            severity=log.severity,
            field_name=log.field_name,
            old_value=log.old_value,
            new_value=log.new_value,
            summary=log.summary,
            details=log.details or {},
            is_acknowledged=log.is_acknowledged,
            detected_at=log.detected_at,
        )
        for log, hostname, ip_addr in rows
    ]


@router.post("/changes/{change_id}/ack")
def acknowledge_change(change_id: int, db: Session = Depends(get_db)):
    row = db.query(AssetChangeLog).filter(AssetChangeLog.id == change_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Değişiklik kaydı bulunamadı.")
    row.is_acknowledged = True
    db.commit()
    return {"id": row.id, "is_acknowledged": True}


@router.post("/changes/ack-all")
def acknowledge_all_changes(db: Session = Depends(get_db)):
    updated = (
        db.query(AssetChangeLog)
        .filter(AssetChangeLog.is_acknowledged.is_(False))
        .update({AssetChangeLog.is_acknowledged: True}, synchronize_session=False)
    )
    db.commit()
    return {"acknowledged_count": updated}


@router.get("/snapshots", response_model=list[AssetSnapshotOut])
def list_snapshots(
    asset_id: Optional[int] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    query = db.query(AssetSnapshot)
    if asset_id is not None:
        query = query.filter(AssetSnapshot.asset_id == asset_id)
    return query.order_by(AssetSnapshot.id.desc()).limit(limit).all()


@router.get("/snapshots/{snapshot_id}", response_model=AssetSnapshotOut)
def get_snapshot(snapshot_id: int, db: Session = Depends(get_db)):
    snap = db.query(AssetSnapshot).filter(AssetSnapshot.id == snapshot_id).first()
    if not snap:
        raise HTTPException(status_code=404, detail="Anlık görüntü bulunamadı.")
    return snap
