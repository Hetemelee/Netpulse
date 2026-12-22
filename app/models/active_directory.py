from datetime import datetime
from typing import TYPE_CHECKING, Optional
from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.types import utcnow

if TYPE_CHECKING:
    from app.models.asset import Asset


class ADDomainConfig(Base):
    """Şifrelenmiş Active Directory / Domain Controller bağlantı yapılandırması."""

    __tablename__ = "ad_domain_configs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    domain_fqdn: Mapped[str] = mapped_column(String(255), nullable=False)
    dc_host: Mapped[str] = mapped_column(String(255), nullable=False)
    port: Mapped[int] = mapped_column(Integer, default=389, nullable=False)
    use_ssl: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    base_dn: Mapped[str] = mapped_column(String(512), nullable=False)
    bind_username: Mapped[str] = mapped_column(String(255), nullable=False)
    bind_password_encrypted: Mapped[str] = mapped_column(Text, nullable=False)

    auto_enqueue_scans: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    last_sync_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_sync_status: Mapped[str] = mapped_column(String(32), default="never", nullable=False)
    last_sync_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    organizational_units: Mapped[list["ADOrganizationalUnit"]] = relationship(
        "ADOrganizationalUnit", back_populates="domain", cascade="all, delete-orphan"
    )
    assets: Mapped[list["Asset"]] = relationship("Asset", back_populates="ad_domain")
    queue_items: Mapped[list["ScanQueueItem"]] = relationship(
        "ScanQueueItem", back_populates="domain", cascade="all, delete-orphan"
    )


class ADOrganizationalUnit(Base):
    """Active Directory OU (Organizational Unit) hiyerarşik ağacı."""

    __tablename__ = "ad_organizational_units"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("ad_domain_configs.id", ondelete="CASCADE"), nullable=True, index=True
    )
    parent_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("ad_organizational_units.id", ondelete="SET NULL"), nullable=True, index=True
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    distinguished_name: Mapped[str] = mapped_column(String(512), unique=True, nullable=False, index=True)
    canonical_path: Mapped[str] = mapped_column(String(512), nullable=False)
    depth: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    asset_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    domain: Mapped[Optional["ADDomainConfig"]] = relationship(
        "ADDomainConfig", back_populates="organizational_units"
    )
    parent: Mapped[Optional["ADOrganizationalUnit"]] = relationship(
        "ADOrganizationalUnit", remote_side=[id], back_populates="children"
    )
    children: Mapped[list["ADOrganizationalUnit"]] = relationship(
        "ADOrganizationalUnit", back_populates="parent"
    )
    assets: Mapped[list["Asset"]] = relationship("Asset", back_populates="ad_ou")


class ScanQueueItem(Base):
    """AD senkronizasyonu veya manuel tetiklemeden gelen ajan-bağımsız tarama kuyruğu."""

    __tablename__ = "scan_queue"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asset_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("assets.id", ondelete="CASCADE"), nullable=True, index=True
    )
    domain_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("ad_domain_configs.id", ondelete="SET NULL"), nullable=True, index=True
    )
    target_host: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    source: Mapped[str] = mapped_column(String(32), default="ad_sync", nullable=False)
    priority: Mapped[int] = mapped_column(Integer, default=50, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False, index=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    scheduled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    asset: Mapped[Optional["Asset"]] = relationship("Asset", back_populates="queue_items")
    domain: Mapped[Optional["ADDomainConfig"]] = relationship("ADDomainConfig", back_populates="queue_items")
