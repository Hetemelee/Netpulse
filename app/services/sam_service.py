import re
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.asset import Asset, DiscoveryAlert
from app.models.sam import AssetSoftware, SoftwareCatalog, SoftwareLicense
from app.services.crypto import get_crypto_service


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def normalize_software_identity(name: str, version: Optional[str] = None) -> tuple[str, str, str]:
    """
    Yazılım adını ve sürümünü normalize ederek tekilleştirme anahtarı üretir.
    Dönüş: (normalized_key, normalized_name, clean_version)
    """
    clean_name = re.sub(r"\s+", " ", (name or "").strip())
    norm_name = clean_name.lower()
    clean_ver = (version or "").strip()
    norm_ver = clean_ver.lower()
    key = f"{norm_name}||{norm_ver}"[:400]
    return key, clean_name[:255], clean_ver[:128]


def _guess_category(name: str, publisher: Optional[str]) -> str:
    low = f"{name} {publisher or ''}".lower()
    if any(k in low for k in ("crowdstrike", "defender", "kaspersky", "sentinelone", "edr", "antivirus", "eset", "sophos", "symantec")):
        return "Security / EDR"
    if any(k in low for k in ("chrome", "edge", "firefox", "brave", "opera")):
        return "Web Browsers"
    if any(k in low for k in ("microsoft 365", "office", "sap gui", "libreoffice", "acrobat", "adobe")):
        return "Business & Productivity"
    if any(k in low for k in ("utorrent", "bittorrent", "limewire", "cheat engine", "steam")):
        return "P2P / Unapproved Risk"
    if any(k in low for k in ("postgresql", "mysql", "nginx", "docker", "python", "visual c++", "openssl", ".net")):
        return "Runtime & Infrastructure"
    return "General Software"


class SAMService:
    """
    SAM (Software Asset Management) & Lisans Uyumluluk Motoru:
    - Kurulu yazılımları normalize ederek merkezi SoftwareCatalog tablosuna tekilleştirir.
    - install_count değerlerini otomatik hesaplar.
    - Lisans havuzu (OEM, Volume, Subscription) üzerinden OVER_LICENSED / EXPIRING_SOON tespit eder.
    - WHITELIST / BLACKLIST / MANDATORY kurallarına göre uyumluluk ihlallerini raporlar.
    """

    def sync_asset_software(self, db: Session, asset: Asset) -> int:
        raw_items = list(asset.software or [])
        seen_catalog_ids: set[int] = set()
        affected_catalog_ids: set[int] = set()

        existing_links = db.query(AssetSoftware).filter(AssetSoftware.asset_id == asset.id).all()
        old_catalog_ids = {lnk.catalog_id for lnk in existing_links}
        affected_catalog_ids.update(old_catalog_ids)

        db.query(AssetSoftware).filter(AssetSoftware.asset_id == asset.id).delete()
        db.flush()

        for sw in raw_items:
            norm_key, clean_name, clean_ver = normalize_software_identity(sw.name, sw.version)
            if not clean_name:
                continue

            catalog = db.query(SoftwareCatalog).filter(SoftwareCatalog.normalized_key == norm_key).first()
            if not catalog:
                # Aynı yazılım adının daha önce WHITELIST/BLACKLIST/MANDATORY sınıfı varsa mirası koru
                sibling = (
                    db.query(SoftwareCatalog)
                    .filter(SoftwareCatalog.normalized_name == clean_name.lower())
                    .first()
                )
                catalog = SoftwareCatalog(
                    normalized_key=norm_key,
                    name=clean_name,
                    normalized_name=clean_name.lower(),
                    version=clean_ver or None,
                    publisher=sw.publisher,
                    category=sibling.category if sibling else _guess_category(clean_name, sw.publisher),
                    classification=sibling.classification if sibling else "UNCLASSIFIED",
                    install_count=0,
                )
                db.add(catalog)
                db.flush()
            elif sw.publisher and not catalog.publisher:
                catalog.publisher = sw.publisher

            if catalog.id in seen_catalog_ids:
                continue
            seen_catalog_ids.add(catalog.id)
            affected_catalog_ids.add(catalog.id)

            db.add(
                AssetSoftware(
                    asset_id=asset.id,
                    catalog_id=catalog.id,
                    installed_name=sw.name,
                    installed_version=sw.version,
                    publisher=sw.publisher,
                    install_date=sw.install_date,
                    size_kb=sw.size_kb,
                    source=sw.source,
                    detected_at=utcnow(),
                )
            )

        db.flush()
        self.recalculate_counts(db, catalog_ids=list(affected_catalog_ids) if affected_catalog_ids else None)
        return len(seen_catalog_ids)

    def recalculate_counts(self, db: Session, catalog_ids: Optional[list[int]] = None) -> None:
        query = db.query(SoftwareCatalog)
        if catalog_ids is not None:
            if not catalog_ids:
                return
            query = query.filter(SoftwareCatalog.id.in_(catalog_ids))
        cats = query.all()
        if not cats:
            return

        counts_q = db.query(AssetSoftware.catalog_id, func.count(func.distinct(AssetSoftware.asset_id)))
        if catalog_ids is not None:
            counts_q = counts_q.filter(AssetSoftware.catalog_id.in_(catalog_ids))
        count_map = dict(counts_q.group_by(AssetSoftware.catalog_id).all())

        for cat in cats:
            cat.install_count = int(count_map.get(cat.id, 0))
        db.flush()

    def backfill_missing_links(self, db: Session) -> int:
        assets = db.query(Asset).all()
        total = 0
        for asset in assets:
            if asset.software:
                total += self.sync_asset_software(db, asset)
        db.commit()
        return total

    def classify_software(
        self,
        db: Session,
        catalog_id: int,
        classification: str,
        category: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> Optional[SoftwareCatalog]:
        item = db.query(SoftwareCatalog).filter(SoftwareCatalog.id == catalog_id).first()
        if not item:
            return None
        item.classification = classification
        if category is not None:
            item.category = category
        if notes is not None:
            item.notes = notes

        if classification == "BLACKLIST" and item.install_count > 0:
            db.add(
                DiscoveryAlert(
                    severity="critical",
                    category="sam_compliance",
                    title=f"Yasaklı Yazılım İşaretlendi: {item.name}",
                    message=f"{item.name} ({item.install_count} cihazda kurulu) BLACKLIST olarak etiketlendi.",
                )
            )
        db.commit()
        db.refresh(item)
        return item

    def create_license(self, db: Session, data: dict[str, Any]) -> SoftwareLicense:
        crypto = get_crypto_service()
        raw_key = data.pop("license_key", None)
        cost_per = data.get("cost_per_seat")
        seats = data.get("purchased_seats", 1)
        if data.get("total_cost") is None and cost_per is not None:
            data["total_cost"] = round(float(cost_per) * int(seats), 2)

        lic = SoftwareLicense(
            **data,
            license_key_encrypted=crypto.encrypt(raw_key) if raw_key else None,
        )
        db.add(lic)
        db.commit()
        db.refresh(lic)
        return lic

    def evaluate_license(self, db: Session, lic: SoftwareLicense) -> dict[str, Any]:
        if lic.match_mode == "catalog" and lic.catalog_id:
            installed_seats = (
                db.query(func.count(func.distinct(AssetSoftware.asset_id)))
                .filter(AssetSoftware.catalog_id == lic.catalog_id)
                .scalar()
                or 0
            )
        else:
            pattern = f"%{lic.software_name_pattern.strip()}%"
            matching_cat_ids = [
                row[0]
                for row in db.query(SoftwareCatalog.id)
                .filter(SoftwareCatalog.name.ilike(pattern))
                .all()
            ]
            if matching_cat_ids:
                installed_seats = (
                    db.query(func.count(func.distinct(AssetSoftware.asset_id)))
                    .filter(AssetSoftware.catalog_id.in_(matching_cat_ids))
                    .scalar()
                    or 0
                )
            else:
                installed_seats = 0

        installed_seats = int(installed_seats)
        purchased = int(lic.purchased_seats or 0)
        available = purchased - installed_seats

        now = utcnow()
        exp = lic.expiration_date
        if exp and exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)

        if installed_seats > purchased:
            status = "OVER_LICENSED"
        elif exp and exp < now:
            status = "EXPIRED"
        elif exp and exp <= now + timedelta(days=30):
            status = "EXPIRING_SOON"
        else:
            status = "COMPLIANT"

        return {
            "id": lic.id,
            "catalog_id": lic.catalog_id,
            "software_name_pattern": lic.software_name_pattern,
            "match_mode": lic.match_mode,
            "vendor": lic.vendor,
            "license_type": lic.license_type,
            "purchased_seats": purchased,
            "installed_seats": installed_seats,
            "available_seats": available,
            "compliance_status": status,
            "cost_per_seat": lic.cost_per_seat,
            "total_cost": lic.total_cost,
            "currency": lic.currency,
            "has_license_key": bool(lic.license_key_encrypted),
            "purchase_date": lic.purchase_date,
            "expiration_date": lic.expiration_date,
            "notes": lic.notes,
            "created_at": lic.created_at,
            "updated_at": lic.updated_at,
        }

    def generate_compliance_report(self, db: Session) -> dict[str, Any]:
        self.recalculate_counts(db)
        licenses = db.query(SoftwareLicense).order_by(SoftwareLicense.id.desc()).all()
        evaluated = [self.evaluate_license(db, l) for l in licenses]

        over_licensed_items = [e for e in evaluated if e["compliance_status"] == "OVER_LICENSED"]
        expiring_items = [e for e in evaluated if e["compliance_status"] in ("EXPIRING_SOON", "EXPIRED")]
        total_spend = round(sum(float(l.total_cost or 0) for l in licenses), 2)

        total_catalog = db.query(func.count(SoftwareCatalog.id)).scalar() or 0
        whitelist_cnt = (
            db.query(func.count(SoftwareCatalog.id))
            .filter(SoftwareCatalog.classification == "WHITELIST")
            .scalar()
            or 0
        )
        blacklist_cats = (
            db.query(SoftwareCatalog).filter(SoftwareCatalog.classification == "BLACKLIST").all()
        )
        mandatory_cats = (
            db.query(SoftwareCatalog).filter(SoftwareCatalog.classification == "MANDATORY").all()
        )

        # Yasaklı yazılım tespit edilen cihazlar
        blacklisted_map: dict[int, dict[str, Any]] = {}
        if blacklist_cats:
            bl_ids = [c.id for c in blacklist_cats]
            rows = (
                db.query(Asset, SoftwareCatalog.name)
                .join(AssetSoftware, AssetSoftware.asset_id == Asset.id)
                .join(SoftwareCatalog, SoftwareCatalog.id == AssetSoftware.catalog_id)
                .filter(SoftwareCatalog.id.in_(bl_ids))
                .all()
            )
            for asset, sw_name in rows:
                entry = blacklisted_map.setdefault(
                    asset.id,
                    {
                        "asset_id": asset.id,
                        "ip_address": asset.ip_address,
                        "hostname": asset.hostname,
                        "device_type": asset.device_type,
                        "logged_in_user": asset.logged_in_user,
                        "software_names": [],
                    },
                )
                if sw_name not in entry["software_names"]:
                    entry["software_names"].append(sw_name)

        # Zorunlu yazılımı eksik iş istasyonu ve sunucular
        missing_mandatory: list[dict[str, Any]] = []
        if mandatory_cats:
            # İsim bazlı grupla (sürüm farklı olsa bile zorunlu yazılım ailesi varsa uyumlu say)
            mandatory_families: dict[str, set[int]] = {}
            for mc in mandatory_cats:
                mandatory_families.setdefault(mc.normalized_name, set()).add(mc.id)

            all_endpoint_assets = (
                db.query(Asset)
                .filter(Asset.device_type.in_(("windows_pc", "windows_server", "linux_server", "macos")))
                .all()
            )
            asset_catalog_map: dict[int, set[int]] = {}
            for aid, cid in db.query(AssetSoftware.asset_id, AssetSoftware.catalog_id).all():
                asset_catalog_map.setdefault(aid, set()).add(cid)

            # Aynı normalized_name taşıyan tüm katalog ID'lerini dahil et
            family_all_cat_ids: dict[str, set[int]] = {}
            for fam_name in mandatory_families:
                ids = {
                    row[0]
                    for row in db.query(SoftwareCatalog.id)
                    .filter(SoftwareCatalog.normalized_name == fam_name)
                    .all()
                }
                display_name = next((mc.name for mc in mandatory_cats if mc.normalized_name == fam_name), fam_name)
                family_all_cat_ids[display_name] = ids

            for asset in all_endpoint_assets:
                installed_cids = asset_catalog_map.get(asset.id, set())
                missing_names = [
                    disp_name
                    for disp_name, cat_ids in family_all_cat_ids.items()
                    if not (installed_cids & cat_ids)
                ]
                if missing_names:
                    missing_mandatory.append({
                        "asset_id": asset.id,
                        "ip_address": asset.ip_address,
                        "hostname": asset.hostname,
                        "device_type": asset.device_type,
                        "logged_in_user": asset.logged_in_user,
                        "software_names": missing_names,
                    })

        notes: list[str] = []
        if over_licensed_items:
            notes.append(f"{len(over_licensed_items)} yazılımda satın alınan lisans adedi aşıldı (OVER_LICENSED).")
        if blacklisted_map:
            notes.append(f"{len(blacklisted_map)} cihazda yasaklı (BLACKLIST) yazılım kurulu tespit edildi.")
        if missing_mandatory:
            notes.append(f"{len(missing_mandatory)} uç nokta/sunucuda zorunlu (MANDATORY) yazılım eksik.")
        if not notes:
            notes.append("Tüm lisans ve yazılım politikaları uyumlu durumda.")

        return {
            "total_catalog_software": total_catalog,
            "total_licenses": len(licenses),
            "over_licensed_count": len(over_licensed_items),
            "expiring_soon_count": len(expiring_items),
            "whitelist_count": whitelist_cnt,
            "blacklist_software_count": len(blacklist_cats),
            "mandatory_software_count": len(mandatory_cats),
            "total_license_spend": total_spend,
            "over_licensed_items": over_licensed_items,
            "expiring_items": expiring_items,
            "blacklisted_detections": list(blacklisted_map.values()),
            "missing_mandatory_assets": missing_mandatory,
            "summary_notes": notes,
        }


_sam_service = SAMService()


def get_sam_service() -> SAMService:
    return _sam_service
