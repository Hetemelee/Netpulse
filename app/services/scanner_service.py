import asyncio
import json
from datetime import datetime, timezone
from typing import Any, AsyncGenerator, Optional

from app.config import get_settings
from app.database import SessionLocal
from app.models.credential import Credential
from app.models.scan_job import ScanJob, ScanLog
from app.scanners.classifier import classify_device
from app.scanners.collector_manager import get_collector_manager
from app.scanners.discovery import _read_arp_cache_sync, discover_host, expand_cidr, get_default_gateways
from app.services.credential_matcher import ResolvedCredential, resolve_credentials_for_ip
from app.services.inventory_service import mark_asset_offline, upsert_discovered_asset


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ScanManager:
    """Arka plan asenkron tarama motoru ve canlı SSE log yayın yöneticisi."""

    def __init__(self):
        self._tasks: dict[int, asyncio.Task] = {}
        self._cancelled: set[int] = set()
        self._subscribers: dict[int, set[asyncio.Queue]] = {}

    def subscribe(self, job_id: int) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=250)
        self._subscribers.setdefault(job_id, set()).add(q)
        return q

    def unsubscribe(self, job_id: int, q: asyncio.Queue) -> None:
        subs = self._subscribers.get(job_id)
        if subs and q in subs:
            subs.remove(q)
            if not subs:
                self._subscribers.pop(job_id, None)

    def _broadcast(self, job_id: int, event_type: str, data: dict[str, Any]) -> None:
        subs = self._subscribers.get(job_id)
        if not subs:
            return
        payload = {"event": event_type, "data": data}
        for q in list(subs):
            try:
                q.put_nowait(payload)
            except asyncio.QueueFull:
                pass

    def _add_log(self, job_id: int, level: str, message: str, target_ip: Optional[str] = None) -> None:
        db = SessionLocal()
        try:
            entry = ScanLog(scan_job_id=job_id, level=level, target_ip=target_ip, message=message)
            db.add(entry)
            db.commit()
            db.refresh(entry)
            self._broadcast(
                job_id,
                "log",
                {
                    "id": entry.id,
                    "level": level,
                    "target_ip": target_ip,
                    "message": message,
                    "created_at": entry.created_at.isoformat(),
                },
            )
        finally:
            db.close()

    def launch_job(self, job_id: int) -> None:
        if job_id in self._tasks and not self._tasks[job_id].done():
            return
        self._cancelled.discard(job_id)
        loop = asyncio.get_running_loop()
        task = loop.create_task(self._execute_scan(job_id))
        self._tasks[job_id] = task

    async def start_in_background(self, job_id: int) -> None:
        """FastAPI BackgroundTasks için ana event loop üzerinde görev başlatır."""
        self.launch_job(job_id)

    def cancel_job(self, job_id: int) -> bool:
        self._cancelled.add(job_id)
        task = self._tasks.get(job_id)
        return bool(task and not task.done())

    async def _attempt_audit(
        self,
        ip: str,
        open_ports: list[int],
        device_type: str,
        creds: list[ResolvedCredential],
        timeout_sec: int,
        job_id: Optional[int] = None,
    ) -> tuple[Optional[dict[str, Any]], Optional[str], Optional[str]]:
        """
        CollectorManager üzerinden WinRM->WMI/RPC, SSH veya SNMP v2c/v3 protokollerini
        otomatik failover desteğiyle yürütür.
        """
        collector = get_collector_manager()
        outcome = await collector.collect(
            ip=ip,
            open_ports=open_ports,
            device_type=device_type,
            creds=creds,
            timeout_sec=timeout_sec,
        )
        if job_id and len(outcome.attempts) > 1 and outcome.audit_data:
            failed_prev = " -> ".join(f"{a.protocol} başarısız" for a in outcome.attempts[:-1])
            self._add_log(
                job_id,
                "INFO",
                f"Protokol otomatik geçişi (fallback): {failed_prev} -> {outcome.method_used} başarılı",
                target_ip=ip,
            )
        return outcome.audit_data, outcome.audit_error, outcome.method_used

    async def _execute_scan(self, job_id: int) -> None:
        settings = get_settings()
        db = SessionLocal()
        try:
            job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
            if not job:
                return
            target_cidr = job.target_cidr
            cred_ids = job.credential_ids or []
            options = job.options or {}
            fast_network = options.get("fast_network_discovery", False)
            hosts = expand_cidr(target_cidr, prioritize_gateways=fast_network)

            # SNMP community listesi
            snmp_comms = [c.secret for c in db.query(Credential).filter(Credential.protocol == "snmp_v2c").all() if c.secret]
            if "public" not in snmp_comms:
                snmp_comms.append("public")

            job.status = "running"
            job.started_at = utcnow()
            job.total_hosts = len(hosts)
            job.scanned_hosts = 0
            job.online_hosts = 0
            job.audited_hosts = 0
            job.progress_pct = 0.0
            db.commit()
        finally:
            db.close()

        gateways = await asyncio.to_thread(get_default_gateways)
        self._add_log(job_id, "INFO", f"Tarama başlatıldı: {target_cidr} ({len(hosts)} hedef IP) · Algılanan Ağ Geçitleri: {gateways}")
        arp_cache = await asyncio.to_thread(_read_arp_cache_sync)
        sem = asyncio.Semaphore(settings.scan_max_concurrency)
        lock = asyncio.Lock()

        counters = {"scanned": 0, "online": 0, "audited": 0}

        async def _process_ip(ip: str):
            if job_id in self._cancelled:
                return

            async with sem:
                if job_id in self._cancelled:
                    return

                disc = await discover_host(
                    ip_str=ip,
                    enable_ping=options.get("enable_ping", True),
                    enable_arp=options.get("enable_arp", True),
                    enable_port_scan=options.get("enable_port_scan", True),
                    ports=options.get("ports"),
                    arp_cache=arp_cache,
                    snmp_communities=snmp_comms,
                    fast_network_mode=fast_network,
                )

                audited_ok = False
                if not disc.is_alive:
                    worker_db = SessionLocal()
                    try:
                        mark_asset_offline(worker_db, ip)
                    finally:
                        worker_db.close()
                else:
                    classification = classify_device(
                        open_ports=disc.open_ports,
                        port_banners=disc.port_banners,
                        vendor=disc.vendor,
                        hostname=disc.hostname,
                        snmp_sys_descr=disc.snmp_sys_descr,
                        ip_address=ip,
                        default_gateways=gateways,
                        snmp_data=disc.snmp_data,
                        web_fingerprint=disc.web_fingerprint,
                    )
                    device_type = classification.device_type
                    inferred_os = classification.inferred_os
                    inferred_model = classification.model
                    inferred_vendor = classification.vendor or disc.vendor

                    self._add_log(
                        job_id,
                        "INFO",
                        f"Canlı cihaz tespit edildi ({device_type}) · MAC: {disc.mac_address or '-'} · Portlar: {disc.open_ports}",
                        target_ip=ip,
                    )

                    audit_data = None
                    audit_error = None
                    worker_db = SessionLocal()
                    try:
                        creds = resolve_credentials_for_ip(worker_db, ip, credential_ids=cred_ids or None)
                        if options.get("enable_audit", True):
                            audit_data, audit_error, method = await self._attempt_audit(
                                ip=ip,
                                open_ports=disc.open_ports,
                                device_type=device_type,
                                creds=creds,
                                timeout_sec=settings.audit_timeout_sec,
                                job_id=job_id,
                            )
                            if audit_data:
                                audited_ok = True
                                if method and method.startswith("snmp") and 161 not in disc.open_ports:
                                    disc.open_ports = sorted(disc.open_ports + [161])
                                post_class = classify_device(
                                    open_ports=disc.open_ports,
                                    port_banners=disc.port_banners,
                                    vendor=audit_data.get("manufacturer") or inferred_vendor,
                                    hostname=audit_data.get("hostname") or disc.hostname,
                                    snmp_sys_descr=audit_data.get("snmp_sys_descr") or disc.snmp_sys_descr,
                                    os_name=audit_data.get("os_name"),
                                    ip_address=ip,
                                    default_gateways=gateways,
                                    snmp_data=audit_data.get("snmp_data") or disc.snmp_data,
                                    web_fingerprint=disc.web_fingerprint,
                                )
                                device_type = post_class.device_type
                                inferred_os = post_class.inferred_os
                                if post_class.model and not audit_data.get("model"):
                                    audit_data["model"] = post_class.model
                                if post_class.vendor and not audit_data.get("manufacturer"):
                                    audit_data["manufacturer"] = post_class.vendor
                                self._add_log(
                                    job_id,
                                    "SUCCESS",
                                    f"{method.upper()} denetimi başarılı: {audit_data.get('hostname') or ip} ({audit_data.get('os_name') or device_type})",
                                    target_ip=ip,
                                )
                            elif audit_error:
                                self._add_log(job_id, "WARN", f"Denetim başarısız: {audit_error}", target_ip=ip)

                        upsert_discovered_asset(
                            db=worker_db,
                            ip_address=ip,
                            discovery_data={
                                "status": "online",
                                "latency_ms": disc.latency_ms,
                                "hostname": disc.hostname,
                                "fqdn": disc.fqdn,
                                "mac_address": disc.mac_address,
                                "vendor": inferred_vendor,
                                "model": inferred_model,
                                "open_ports": disc.open_ports,
                                "port_banners": disc.port_banners,
                                "device_type": device_type,
                                "os_name": inferred_os,
                            },
                            audit_data=audit_data,
                            audit_error=audit_error,
                            scan_job_id=job_id,
                            trigger_source="scan",
                        )
                    finally:
                        worker_db.close()

                async with lock:
                    counters["scanned"] += 1
                    if disc.is_alive:
                        counters["online"] += 1
                    if audited_ok:
                        counters["audited"] += 1

                    pct = round((counters["scanned"] / max(len(hosts), 1)) * 100, 1)
                    prog_db = SessionLocal()
                    try:
                        j = prog_db.query(ScanJob).filter(ScanJob.id == job_id).first()
                        if j:
                            j.scanned_hosts = counters["scanned"]
                            j.online_hosts = counters["online"]
                            j.audited_hosts = counters["audited"]
                            j.progress_pct = pct
                            prog_db.commit()
                    finally:
                        prog_db.close()

                    self._broadcast(
                        job_id,
                        "progress",
                        {
                            "scanned_hosts": counters["scanned"],
                            "total_hosts": len(hosts),
                            "online_hosts": counters["online"],
                            "audited_hosts": counters["audited"],
                            "progress_pct": pct,
                        },
                    )

        try:
            await asyncio.gather(*(_process_ip(ip) for ip in hosts))
            final_status = "cancelled" if job_id in self._cancelled else "completed"
            fin_db = SessionLocal()
            try:
                j = fin_db.query(ScanJob).filter(ScanJob.id == job_id).first()
                if j:
                    j.status = final_status
                    j.progress_pct = 100.0 if final_status == "completed" else j.progress_pct
                    j.completed_at = utcnow()
                    fin_db.commit()
            finally:
                fin_db.close()

            msg = (
                f"Tarama kullanıcı tarafından durduruldu ({counters['scanned']}/{len(hosts)})."
                if final_status == "cancelled"
                else f"Tarama tamamlandı: {counters['online']} canlı cihaz, {counters['audited']} tam denetim."
            )
            self._add_log(job_id, "SUCCESS" if final_status == "completed" else "WARN", msg)
            self._broadcast(job_id, "done", {"status": final_status})
        except Exception as exc:
            err_db = SessionLocal()
            try:
                j = err_db.query(ScanJob).filter(ScanJob.id == job_id).first()
                if j:
                    j.status = "failed"
                    j.error_summary = str(exc)
                    j.completed_at = utcnow()
                    err_db.commit()
            finally:
                err_db.close()
            self._add_log(job_id, "ERROR", f"Tarama motoru kritik hatası: {exc}")
            self._broadcast(job_id, "done", {"status": "failed", "error": str(exc)})


_scan_manager = ScanManager()


def get_scan_manager() -> ScanManager:
    return _scan_manager


async def sse_scan_stream(job_id: int) -> AsyncGenerator[str, None]:
    """FastAPI StreamingResponse için SSE olay akışı üreticisi."""
    manager = get_scan_manager()
    queue = manager.subscribe(job_id)
    try:
        # Mevcut görev durumunu anında gönder
        db = SessionLocal()
        try:
            job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
            logs = (
                db.query(ScanLog)
                .filter(ScanLog.scan_job_id == job_id)
                .order_by(ScanLog.id.asc())
                .all()
            )
            if job:
                init_prog = {
                    "scanned_hosts": job.scanned_hosts,
                    "total_hosts": job.total_hosts,
                    "online_hosts": job.online_hosts,
                    "audited_hosts": job.audited_hosts,
                    "progress_pct": job.progress_pct,
                    "status": job.status,
                }
                yield f"event: progress\ndata: {json.dumps(init_prog)}\n\n"
            for entry in logs:
                item = {
                    "id": entry.id,
                    "level": entry.level,
                    "target_ip": entry.target_ip,
                    "message": entry.message,
                    "created_at": entry.created_at.isoformat(),
                }
                yield f"event: log\ndata: {json.dumps(item)}\n\n"
            if job and job.status in ("completed", "failed", "cancelled"):
                yield f"event: done\ndata: {json.dumps({'status': job.status})}\n\n"
                return
        finally:
            db.close()

        while True:
            try:
                msg = await asyncio.wait_for(queue.get(), timeout=15.0)
                yield f"event: {msg['event']}\ndata: {json.dumps(msg['data'])}\n\n"
                if msg["event"] == "done":
                    break
            except asyncio.TimeoutError:
                yield ": keepalive\n\n"
    finally:
        manager.unsubscribe(job_id, queue)
