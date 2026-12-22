from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.sam import SoftwareCatalog, SoftwareLicense
from app.schemas.sam import (
    ComplianceReportOut,
    SoftwareCatalogOut,
    SoftwareClassificationIn,
    SoftwareLicenseCreate,
    SoftwareLicenseOut,
    SoftwareLicenseUpdate,
)
from app.services.crypto import get_crypto_service
from app.services.sam_service import get_sam_service

router = APIRouter(prefix="/api/sam", tags=["SAM & License Compliance"])


@router.get("/catalog", response_model=list[SoftwareCatalogOut])
def list_software_catalog(
    q: Optional[str] = Query(default=None),
    classification: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    limit: int = Query(default=250, ge=1, le=1000),
    db: Session = Depends(get_db),
):
    query = db.query(SoftwareCatalog)
    if q:
        like = f"%{q.strip()}%"
        query = query.filter(
            or_(
                SoftwareCatalog.name.ilike(like),
                SoftwareCatalog.publisher.ilike(like),
                SoftwareCatalog.version.ilike(like),
            )
        )
    if classification and classification != "all":
        query = query.filter(SoftwareCatalog.classification == classification.upper())
    if category and category != "all":
        query = query.filter(SoftwareCatalog.category == category)
    return query.order_by(SoftwareCatalog.install_count.desc(), SoftwareCatalog.name.asc()).limit(limit).all()


@router.patch("/catalog/{catalog_id}/classification", response_model=SoftwareCatalogOut)
def update_software_classification(
    catalog_id: int,
    payload: SoftwareClassificationIn,
    db: Session = Depends(get_db),
):
    sam = get_sam_service()
    item = sam.classify_software(
        db=db,
        catalog_id=catalog_id,
        classification=payload.classification,
        category=payload.category,
        notes=payload.notes,
    )
    if not item:
        raise HTTPException(status_code=404, detail="Yazılım katalog kaydı bulunamadı.")
    return item


@router.post("/sync")
def sync_sam_catalog(db: Session = Depends(get_db)):
    """Tüm varlıkların kurulu yazılımlarını merkezi SoftwareCatalog tablosuna eşitleyip sayıları yeniden hesaplar."""
    sam = get_sam_service()
    linked = sam.backfill_missing_links(db)
    sam.recalculate_counts(db)
    db.commit()
    return {"linked_software_items": linked}


@router.get("/licenses", response_model=list[SoftwareLicenseOut])
def list_licenses(db: Session = Depends(get_db)):
    sam = get_sam_service()
    sam.recalculate_counts(db)
    rows = db.query(SoftwareLicense).order_by(SoftwareLicense.id.desc()).all()
    return [SoftwareLicenseOut(**sam.evaluate_license(db, r)) for r in rows]


@router.post("/licenses", response_model=SoftwareLicenseOut, status_code=201)
def create_license(payload: SoftwareLicenseCreate, db: Session = Depends(get_db)):
    sam = get_sam_service()
    data = payload.model_dump()
    if data.get("catalog_id") and not db.query(SoftwareCatalog).filter(SoftwareCatalog.id == data["catalog_id"]).first():
        raise HTTPException(status_code=404, detail="Seçili katalog yazılımı bulunamadı.")
    lic = sam.create_license(db, data)
    return SoftwareLicenseOut(**sam.evaluate_license(db, lic))


@router.patch("/licenses/{license_id}", response_model=SoftwareLicenseOut)
def update_license(license_id: int, payload: SoftwareLicenseUpdate, db: Session = Depends(get_db)):
    lic = db.query(SoftwareLicense).filter(SoftwareLicense.id == license_id).first()
    if not lic:
        raise HTTPException(status_code=404, detail="Lisans kaydı bulunamadı.")
    updates = payload.model_dump(exclude_unset=True)
    raw_key = updates.pop("license_key", None)
    for k, v in updates.items():
        setattr(lic, k, v)
    if raw_key:
        lic.license_key_encrypted = get_crypto_service().encrypt(raw_key)
    db.commit()
    db.refresh(lic)
    return SoftwareLicenseOut(**get_sam_service().evaluate_license(db, lic))


@router.delete("/licenses/{license_id}", status_code=204)
def delete_license(license_id: int, db: Session = Depends(get_db)):
    lic = db.query(SoftwareLicense).filter(SoftwareLicense.id == license_id).first()
    if not lic:
        raise HTTPException(status_code=404, detail="Lisans kaydı bulunamadı.")
    db.delete(lic)
    db.commit()
    return Response(status_code=204)


@router.get("/compliance", response_model=ComplianceReportOut)
def get_compliance_summary(db: Session = Depends(get_db)):
    return ComplianceReportOut(**get_sam_service().generate_compliance_report(db))


@router.get("/compliance/report")
def get_targeted_compliance_report(
    type: str = Query(default="all", pattern="^(all|blacklist|mandatory|over_licensed|expiring)$"),
    db: Session = Depends(get_db),
):
    """Tek tıkla yasaklı yazılım bulunan cihazları, zorunlu yazılım eksiklerini veya lisans aşımlarını döner."""
    report = get_sam_service().generate_compliance_report(db)
    if type == "blacklist":
        return {"report_type": "blacklist", "count": len(report["blacklisted_detections"]), "items": report["blacklisted_detections"]}
    if type == "mandatory":
        return {"report_type": "mandatory", "count": len(report["missing_mandatory_assets"]), "items": report["missing_mandatory_assets"]}
    if type == "over_licensed":
        return {"report_type": "over_licensed", "count": len(report["over_licensed_items"]), "items": report["over_licensed_items"]}
    if type == "expiring":
        return {"report_type": "expiring", "count": len(report["expiring_items"]), "items": report["expiring_items"]}
    return report
