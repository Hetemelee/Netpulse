from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.active_directory import ADDomainConfig, ADOrganizationalUnit, ScanQueueItem
from app.schemas.active_directory import (
    ADDomainCreate,
    ADDomainOut,
    ADDomainUpdate,
    ADOrganizationalUnitOut,
    ADSyncResultOut,
    ScanQueueItemOut,
)
from app.services.ad_sync_service import get_ad_sync_service
from app.services.crypto import get_crypto_service

router = APIRouter(prefix="/api/ad", tags=["Active Directory"])


def _to_domain_out(dom: ADDomainConfig) -> ADDomainOut:
    return ADDomainOut(
        id=dom.id,
        name=dom.name,
        domain_fqdn=dom.domain_fqdn,
        dc_host=dom.dc_host,
        port=dom.port,
        use_ssl=dom.use_ssl,
        base_dn=dom.base_dn,
        bind_username=dom.bind_username,
        password_mask="••••••••" if dom.bind_password_encrypted else "",
        auto_enqueue_scans=dom.auto_enqueue_scans,
        is_active=dom.is_active,
        last_sync_at=dom.last_sync_at,
        last_sync_status=dom.last_sync_status,
        last_sync_summary=dom.last_sync_summary,
        created_at=dom.created_at,
        updated_at=dom.updated_at,
    )


@router.get("/domains", response_model=list[ADDomainOut])
def list_ad_domains(db: Session = Depends(get_db)):
    rows = db.query(ADDomainConfig).order_by(ADDomainConfig.id.asc()).all()
    return [_to_domain_out(r) for r in rows]


@router.post("/domains", response_model=ADDomainOut, status_code=201)
def create_ad_domain(payload: ADDomainCreate, db: Session = Depends(get_db)):
    crypto = get_crypto_service()
    existing = db.query(ADDomainConfig).filter(ADDomainConfig.domain_fqdn == payload.domain_fqdn).first()
    if existing:
        raise HTTPException(status_code=400, detail="Bu Active Directory domain FQDN zaten tanımlı.")

    data = payload.model_dump()
    raw_pass = data.pop("bind_password")
    dom = ADDomainConfig(**data, bind_password_encrypted=crypto.encrypt(raw_pass))
    db.add(dom)
    db.commit()
    db.refresh(dom)
    return _to_domain_out(dom)


@router.patch("/domains/{domain_id}", response_model=ADDomainOut)
def update_ad_domain(domain_id: int, payload: ADDomainUpdate, db: Session = Depends(get_db)):
    dom = db.query(ADDomainConfig).filter(ADDomainConfig.id == domain_id).first()
    if not dom:
        raise HTTPException(status_code=404, detail="AD Domain yapılandırması bulunamadı.")

    updates = payload.model_dump(exclude_unset=True)
    raw_pass = updates.pop("bind_password", None)
    for k, v in updates.items():
        setattr(dom, k, v)
    if raw_pass:
        dom.bind_password_encrypted = get_crypto_service().encrypt(raw_pass)
    db.commit()
    db.refresh(dom)
    return _to_domain_out(dom)


@router.delete("/domains/{domain_id}", status_code=204)
def delete_ad_domain(domain_id: int, db: Session = Depends(get_db)):
    dom = db.query(ADDomainConfig).filter(ADDomainConfig.id == domain_id).first()
    if not dom:
        raise HTTPException(status_code=404, detail="AD Domain yapılandırması bulunamadı.")
    db.delete(dom)
    db.commit()
    return Response(status_code=204)


@router.post("/domains/{domain_id}/sync", response_model=ADSyncResultOut)
async def sync_ad_domain(
    domain_id: int,
    resolve_dns: bool = Query(default=True),
    db: Session = Depends(get_db),
):
    """Domain Controller'a ldap3 ile bağlanıp aktif bilgisayarları ve OU hiyerarşisini senkronize eder."""
    svc = get_ad_sync_service()
    try:
        res = await svc.sync_domain(db=db, domain_id=domain_id, resolve_dns=resolve_dns)
        return ADSyncResultOut(**res)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"AD LDAP senkronizasyon hatası: {exc}") from exc


@router.get("/ous", response_model=list[ADOrganizationalUnitOut])
def list_ad_ous(
    domain_id: Optional[int] = Query(default=None),
    db: Session = Depends(get_db),
):
    query = db.query(ADOrganizationalUnit)
    if domain_id is not None:
        query = query.filter(ADOrganizationalUnit.domain_id == domain_id)
    return query.order_by(ADOrganizationalUnit.canonical_path.asc(), ADOrganizationalUnit.depth.asc()).all()


@router.get("/queue", response_model=list[ScanQueueItemOut])
def list_scan_queue(
    status: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    query = db.query(ScanQueueItem)
    if status and status != "all":
        query = query.filter(ScanQueueItem.status == status)
    return query.order_by(ScanQueueItem.status.asc(), ScanQueueItem.priority.asc(), ScanQueueItem.id.desc()).limit(limit).all()


@router.post("/queue/process")
async def process_ad_scan_queue(
    max_items: int = Query(default=25, ge=1, le=200),
    db: Session = Depends(get_db),
):
    """AD senkronizasyonuyla scan_queue'ya alınan bekleyen cihazları ajan-bağımsız tarar."""
    svc = get_ad_sync_service()
    return await svc.process_scan_queue(db=db, max_items=max_items)
