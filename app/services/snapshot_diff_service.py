import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Optional
from sqlalchemy.orm import Session

from app.models.asset import Asset, DiscoveryAlert
from app.models.sam import SoftwareCatalog
from app.models.snapshot import AssetChangeLog, AssetSnapshot


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _fmt_gb(num_bytes: Optional[int]) -> str:
    if not num_bytes:
        return "0 GB"
    return f"{round(num_bytes / (1024 ** 3), 1)} GB"


def _software_map(sw_list: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for sw in sw_list:
        name = (sw.get("name") or "").strip()
        if not name:
            continue
        key = name.lower()
        out[key] = {
            "name": name,
            "version": (sw.get("version") or "").strip(),
            "publisher": (sw.get("publisher") or "").strip(),
        }
    return out


class SnapshotDiffEngine:
    """
    Cihazların donanım, yazılım, sistem ve güvenlik anlık görüntülerini (AssetSnapshot)
    saklar ve bir önceki sürümle karşılaştırarak AssetChangeLog kayıtları üretir.
    """

    def build_snapshot_payload(self, asset: Asset) -> dict[str, Any]:
        disks = sorted(
            [
                {
                    "device": d.get("device"),
                    "filesystem": d.get("filesystem"),
                    "size_bytes": d.get("size_bytes"),
                    "media_type": d.get("media_type"),
                    "health_status": d.get("health_status"),
                }
                for d in (asset.disks or [])
                if isinstance(d, dict)
            ],
            key=lambda x: str(x.get("device") or ""),
        )
        software = sorted(
            [
                {
                    "name": sw.name,
                    "version": sw.version or "",
                    "publisher": sw.publisher or "",
                }
                for sw in (asset.software or [])
            ],
            key=lambda x: (x["name"].lower(), x["version"]),
        )
        local_admins = sorted(
            [
                a.get("name") if isinstance(a, dict) else str(a)
                for a in (asset.local_admins or [])
            ]
        )
        return {
            "ip_address": asset.ip_address,
            "hostname": asset.hostname,
            "fqdn": asset.fqdn,
            "mac_address": asset.mac_address,
            "device_type": asset.device_type,
            "os_name": asset.os_name,
            "os_version": asset.os_version,
            "os_arch": asset.os_arch,
            "manufacturer": asset.manufacturer,
            "model": asset.model,
            "serial_number": asset.serial_number,
            "bios_serial": asset.bios_serial,
            "motherboard_serial": asset.motherboard_serial,
            "cpu_model": asset.cpu_model,
            "cpu_cores": asset.cpu_cores,
            "ram_bytes": asset.ram_bytes,
            "ram_slots_count": len(asset.ram_slots or []),
            "ram_slots": asset.ram_slots or [],
            "gpu_info": asset.gpu_info or [],
            "os_license_status": asset.os_license_status,
            "windows_product_key_masked": asset.windows_product_key_masked,
            "logged_in_user": asset.logged_in_user,
            "local_admins": local_admins,
            "antivirus_status": asset.antivirus_status or {},
            "disks": disks,
            "software": software,
        }

    def compute_hash(self, payload: dict[str, Any]) -> str:
        serialized = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    def diff_snapshots(
        self,
        db: Session,
        asset: Asset,
        prev_data: dict[str, Any],
        curr_data: dict[str, Any],
        snapshot_id: int,
        previous_snapshot_id: int,
    ) -> list[AssetChangeLog]:
        logs: list[AssetChangeLog] = []
        now = utcnow()

        def _add(
            category: str,
            change_type: str,
            severity: str,
            field_name: str,
            old_val: Optional[str],
            new_val: Optional[str],
            summary: str,
            details: Optional[dict[str, Any]] = None,
        ):
            entry = AssetChangeLog(
                asset_id=asset.id,
                snapshot_id=snapshot_id,
                previous_snapshot_id=previous_snapshot_id,
                category=category,
                change_type=change_type,
                severity=severity,
                field_name=field_name[:128],
                old_value=str(old_val)[:500] if old_val is not None else None,
                new_value=str(new_val)[:500] if new_val is not None else None,
                summary=summary[:500],
                details=details or {},
                detected_at=now,
            )
            db.add(entry)
            logs.append(entry)

            if severity == "CRITICAL":
                db.add(
                    DiscoveryAlert(
                        asset_id=asset.id,
                        severity="critical",
                        category="inventory_change",
                        title=f"Kritik Envanter Değişimi: {asset.hostname or asset.ip_address}",
                        message=summary,
                    )
                )

        # 1. Bellek (RAM) Değişimi
        old_ram = prev_data.get("ram_bytes")
        new_ram = curr_data.get("ram_bytes")
        if old_ram and new_ram and old_ram != new_ram:
            if new_ram < old_ram:
                _add(
                    "hardware",
                    "MODIFIED",
                    "CRITICAL",
                    "ram_bytes",
                    _fmt_gb(old_ram),
                    _fmt_gb(new_ram),
                    f"RAM {_fmt_gb(old_ram)} -> {_fmt_gb(new_ram)} düştü [CRITICAL]",
                )
            else:
                _add(
                    "hardware",
                    "MODIFIED",
                    "INFO",
                    "ram_bytes",
                    _fmt_gb(old_ram),
                    _fmt_gb(new_ram),
                    f"RAM {_fmt_gb(old_ram)} -> {_fmt_gb(new_ram)} yükseltildi",
                )

        # 2. İşlemci & Seri No Değişimi
        old_cores = prev_data.get("cpu_cores")
        new_cores = curr_data.get("cpu_cores")
        if old_cores and new_cores and old_cores != new_cores:
            sev = "CRITICAL" if new_cores < old_cores else "INFO"
            _add(
                "hardware",
                "MODIFIED",
                sev,
                "cpu_cores",
                str(old_cores),
                str(new_cores),
                f"CPU çekirdek sayısı değişti: {old_cores} -> {new_cores}",
            )

        for serial_field, label in (("bios_serial", "BIOS Seri No"), ("motherboard_serial", "Anakart Seri No")):
            old_s = prev_data.get(serial_field)
            new_s = curr_data.get(serial_field)
            if old_s and new_s and old_s != new_s:
                _add(
                    "hardware",
                    "MODIFIED",
                    "CRITICAL",
                    serial_field,
                    old_s,
                    new_s,
                    f"{label} değişti: {old_s} -> {new_s}",
                )

        # 3. Disk Ekleme / Çıkarma / Sağlık Değişimi
        old_disks = {str(d.get("device")): d for d in prev_data.get("disks", []) if d.get("device")}
        new_disks = {str(d.get("device")): d for d in curr_data.get("disks", []) if d.get("device")}
        for dev in sorted(set(new_disks) - set(old_disks)):
            d = new_disks[dev]
            _add(
                "hardware",
                "ADDED",
                "INFO",
                f"disk:{dev}",
                None,
                _fmt_gb(d.get("size_bytes")),
                f"Yeni disk eklendi: {dev} ({_fmt_gb(d.get('size_bytes'))} · {d.get('media_type') or 'Disk'})",
            )
        for dev in sorted(set(old_disks) - set(new_disks)):
            d = old_disks[dev]
            _add(
                "hardware",
                "REMOVED",
                "CRITICAL",
                f"disk:{dev}",
                _fmt_gb(d.get("size_bytes")),
                None,
                f"Disk çıkarıldı veya kayboldu: {dev} [CRITICAL]",
            )
        for dev in sorted(set(old_disks) & set(new_disks)):
            oh = old_disks[dev].get("health_status")
            nh = new_disks[dev].get("health_status")
            if oh and nh and oh != nh and nh.lower() not in ("healthy", "ok"):
                _add(
                    "hardware",
                    "MODIFIED",
                    "CRITICAL",
                    f"disk_health:{dev}",
                    oh,
                    nh,
                    f"Disk sağlık uyarısı ({dev}): {oh} -> {nh}",
                )

        # 4. Sistem / Ağ Değişimi (IP, Hostname, OS sürümü, MAC)
        for field_name, category, sev, desc in (
            ("ip_address", "network", "WARNING", "IP adresi değişti"),
            ("hostname", "system", "WARNING", "Hostname değişti"),
            ("os_version", "system", "INFO", "OS sürümü güncellendi"),
            ("os_name", "system", "INFO", "İşletim sistemi değişti"),
            ("mac_address", "network", "CRITICAL", "MAC adresi değişti"),
        ):
            ov = prev_data.get(field_name)
            nv = curr_data.get(field_name)
            if ov and nv and ov != nv:
                _add(
                    category,
                    "MODIFIED",
                    sev,
                    field_name,
                    ov,
                    nv,
                    f"{desc}: {ov} -> {nv}",
                )

        # 5. Güvenlik & Antivirüs / Local Admins
        old_av = (prev_data.get("antivirus_status") or {}).get("status")
        new_av = (curr_data.get("antivirus_status") or {}).get("status")
        if old_av and new_av and old_av != new_av:
            sev = "CRITICAL" if new_av == "Disabled" else "INFO"
            _add(
                "security",
                "MODIFIED",
                sev,
                "antivirus_status",
                old_av,
                new_av,
                f"Antivirüs / Defender durumu değişti: {old_av} -> {new_av}",
            )

        old_admins = set(prev_data.get("local_admins") or [])
        new_admins = set(curr_data.get("local_admins") or [])
        for adm in sorted(new_admins - old_admins):
            _add(
                "security",
                "ADDED",
                "WARNING",
                "local_admins",
                None,
                adm,
                f"Yerel Administrators grubuna yeni hesap eklendi: {adm}",
            )
        for adm in sorted(old_admins - new_admins):
            _add(
                "security",
                "REMOVED",
                "INFO",
                "local_admins",
                adm,
                None,
                f"Yerel Administrators grubundan hesap çıkarıldı: {adm}",
            )

        # 6. Yazılım Değişimleri
        old_sw = _software_map(prev_data.get("software", []))
        new_sw = _software_map(curr_data.get("software", []))
        blacklisted_names = {
            row[0].lower()
            for row in db.query(SoftwareCatalog.normalized_name)
            .filter(SoftwareCatalog.classification == "BLACKLIST")
            .all()
        }
        mandatory_names = {
            row[0].lower()
            for row in db.query(SoftwareCatalog.normalized_name)
            .filter(SoftwareCatalog.classification == "MANDATORY")
            .all()
        }

        for k in sorted(set(new_sw) - set(old_sw)):
            item = new_sw[k]
            is_bl = item["name"].lower() in blacklisted_names
            _add(
                "software",
                "ADDED",
                "CRITICAL" if is_bl else "INFO",
                f"software:{item['name']}",
                None,
                item["version"] or "installed",
                f"{item['name']} {item['version'] or ''} kuruldu [ADDED]".strip()
                + (" (YASAKLI YAZILIM!)" if is_bl else ""),
            )

        for k in sorted(set(old_sw) - set(new_sw)):
            item = old_sw[k]
            is_mand = item["name"].lower() in mandatory_names
            _add(
                "software",
                "REMOVED",
                "CRITICAL" if is_mand else "WARNING",
                f"software:{item['name']}",
                item["version"] or "installed",
                None,
                f"{item['name']} {item['version'] or ''} kaldırıldı [REMOVED]".strip()
                + (" (ZORUNLU YAZILIM!)" if is_mand else ""),
            )

        for k in sorted(set(old_sw) & set(new_sw)):
            ov = old_sw[k]["version"]
            nv = new_sw[k]["version"]
            if ov and nv and ov != nv:
                _add(
                    "software",
                    "MODIFIED",
                    "INFO",
                    f"software:{new_sw[k]['name']}",
                    ov,
                    nv,
                    f"{new_sw[k]['name']} güncellendi: {ov} -> {nv}",
                )

        return logs

    def record_snapshot_and_diff(
        self,
        db: Session,
        asset: Asset,
        scan_job_id: Optional[int] = None,
        trigger_source: str = "scan",
        force: bool = False,
    ) -> tuple[Optional[AssetSnapshot], list[AssetChangeLog]]:
        """
        Varlık için yeni bir anlık görüntü alır, öncekiyle farklıysa veya force=True ise
        AssetSnapshot kaydeder ve SnapshotDiffEngine fark analizini çalıştırır.
        """
        payload = self.build_snapshot_payload(asset)
        snap_hash = self.compute_hash(payload)

        prev_snap = (
            db.query(AssetSnapshot)
            .filter(AssetSnapshot.asset_id == asset.id)
            .order_by(AssetSnapshot.id.desc())
            .first()
        )
        if prev_snap and prev_snap.snapshot_hash == snap_hash and not force:
            return None, []

        hw_summary = {
            "ram_bytes": asset.ram_bytes,
            "cpu_cores": asset.cpu_cores,
            "disk_count": len(asset.disks or []),
            "software_count": len(asset.software or []),
            "os_version": asset.os_version,
            "ip_address": asset.ip_address,
            "hostname": asset.hostname,
        }
        now = utcnow()
        snap = AssetSnapshot(
            asset_id=asset.id,
            scan_job_id=scan_job_id,
            snapshot_hash=snap_hash,
            trigger_source=trigger_source,
            inventory_data=payload,
            hardware_summary=hw_summary,
            created_at=now,
        )
        db.add(snap)
        db.flush()
        asset.last_snapshot_at = now

        changes: list[AssetChangeLog] = []
        if prev_snap:
            changes = self.diff_snapshots(
                db=db,
                asset=asset,
                prev_data=prev_snap.inventory_data or {},
                curr_data=payload,
                snapshot_id=snap.id,
                previous_snapshot_id=prev_snap.id,
            )

        return snap, changes


_snapshot_engine = SnapshotDiffEngine()


def get_snapshot_diff_engine() -> SnapshotDiffEngine:
    return _snapshot_engine
