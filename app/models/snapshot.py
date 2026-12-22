from datetime import datetime
from typing import TYPE_CHECKING, Optional
from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.types import JSONB_COMPAT, utcnow

if TYPE_CHECKING:
    from app.models.asset import Asset


class AssetSnapshot(Base):
    """Başarılı denetim sonrasında varlığın tam donanım/yazılım durumunu JSONB/JSON saklayan anlık görüntü."""

    __tablename__ = "asset_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scan_job_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True
    )
    snapshot_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    trigger_source: Mapped[str] = mapped_column(String(32), default="scan", nullable=False)

    inventory_data: Mapped[dict] = mapped_column(JSONB_COMPAT, default=dict, nullable=False)
    hardware_summary: Mapped[dict] = mapped_column(JSONB_COMPAT, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    asset: Mapped["Asset"] = relationship("Asset", back_populates="snapshots")
    change_logs: Mapped[list["AssetChangeLog"]] = relationship(
        "AssetChangeLog",
        foreign_keys="AssetChangeLog.snapshot_id",
        back_populates="snapshot",
        cascade="all, delete-orphan",
    )


class AssetChangeLog(Base):
    """SnapshotDiffEngine tarafından tespit edilen donanım, yazılım, sistem ve güvenlik değişimleri."""

    __tablename__ = "asset_change_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    snapshot_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("asset_snapshots.id", ondelete="SET NULL"), nullable=True, index=True
    )
    previous_snapshot_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("asset_snapshots.id", ondelete="SET NULL"), nullable=True
    )

    # Kategori: hardware, software, system, network, security, license
    category: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    # Eylem: ADDED, REMOVED, MODIFIED
    change_type: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    # Önem: INFO, WARNING, CRITICAL
    severity: Mapped[str] = mapped_column(String(16), default="INFO", nullable=False, index=True)

    field_name: Mapped[str] = mapped_column(String(128), nullable=False)
    old_value: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    new_value: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    summary: Mapped[str] = mapped_column(String(512), nullable=False)
    details: Mapped[dict] = mapped_column(JSONB_COMPAT, default=dict, nullable=False)
    is_acknowledged: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    asset: Mapped["Asset"] = relationship("Asset", back_populates="change_logs")
    snapshot: Mapped[Optional["AssetSnapshot"]] = relationship(
        "AssetSnapshot", foreign_keys=[snapshot_id], back_populates="change_logs"
    )

    __table_args__ = (
        Index("ix_change_logs_asset_detected", "asset_id", "detected_at"),
    )
