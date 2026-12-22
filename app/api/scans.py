from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.scan_job import ScanJob, ScanLog
from app.schemas.scan import ScanJobCreate, ScanJobOut, ScanLogOut
from app.services.demo_seeder import seed_demo_environment
from app.services.scanner_service import get_scan_manager, sse_scan_stream

router = APIRouter(prefix="/api/scans", tags=["Scans"])


@router.get("", response_model=list[ScanJobOut])
def list_scans(db: Session = Depends(get_db)):
    return db.query(ScanJob).order_by(ScanJob.created_at.desc()).limit(50).all()


@router.post("", response_model=ScanJobOut, status_code=201)
async def create_and_start_scan(
    payload: ScanJobCreate,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    """Yeni bir ağ tarama görevi oluşturur ve arka planda asenkron başlatır."""
    job = ScanJob(
        name=payload.name,
        target_cidr=payload.target_cidr,
        status="queued",
        credential_ids=payload.credential_ids,
        options=payload.options.model_dump(),
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    manager = get_scan_manager()
    background_tasks.add_task(manager.start_in_background, job.id)
    return job


@router.get("/{job_id}", response_model=ScanJobOut)
def get_scan(job_id: int, db: Session = Depends(get_db)):
    job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Tarama görevi bulunamadı.")
    return job


@router.get("/{job_id}/logs", response_model=list[ScanLogOut])
def get_scan_logs(job_id: int, db: Session = Depends(get_db)):
    job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Tarama görevi bulunamadı.")
    return db.query(ScanLog).filter(ScanLog.scan_job_id == job_id).order_by(ScanLog.id.asc()).all()


@router.get("/{job_id}/stream")
async def stream_scan_events(job_id: int, db: Session = Depends(get_db)):
    """Server-Sent Events (SSE) ile canlı tarama ilerlemesi ve konsol log akışı."""
    job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Tarama görevi bulunamadı.")
    return StreamingResponse(
        sse_scan_stream(job_id),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.post("/{job_id}/cancel")
def cancel_scan(job_id: int, db: Session = Depends(get_db)):
    job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Tarama görevi bulunamadı.")
    if job.status not in ("queued", "running"):
        return {"status": job.status, "message": "Tarama zaten sonlanmış."}
    get_scan_manager().cancel_job(job_id)
    return {"status": "cancelling", "message": "Tarama durdurma sinyali gönderildi."}


@router.post("/demo-seed")
def load_demo_dataset(db: Session = Depends(get_db)):
    """Arayüzü ve raporları anında test edebilmek için örnek kurumsal LAN/VLAN verisi yükler."""
    return seed_demo_environment(db)
