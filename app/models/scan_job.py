from datetime import datetime, timezone
from typing import Optional
from sqlalchemy import DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ScanJob(Base):
    """Ağ keşfi ve envanter toplama tarama görevleri."""

    __tablename__ = "scan_jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    target_cidr: Mapped[str] = mapped_column(String(512), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="queued", nullable=False, index=True)  # queued, running, completed, failed, cancelled

    total_hosts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    scanned_hosts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    online_hosts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    audited_hosts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    progress_pct: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)

    credential_ids: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    options: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    error_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    logs: Mapped[list["ScanLog"]] = relationship(
        "ScanLog", back_populates="scan_job", cascade="all, delete-orphan", order_by="ScanLog.id"
    )


class ScanLog(Base):
    """Canlı tarama konsolu için zaman damgalı log kayıtları."""

    __tablename__ = "scan_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_job_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    level: Mapped[str] = mapped_column(String(16), default="INFO", nullable=False)  # INFO, SUCCESS, WARN, ERROR
    target_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    scan_job: Mapped["ScanJob"] = relationship("ScanJob", back_populates="logs")

