from datetime import datetime
from typing import TYPE_CHECKING, Optional
from sqlalchemy import BigInteger, Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.types import utcnow

if TYPE_CHECKING:
    from app.models.asset import Asset


class SoftwareCatalog(Base):
    """Tüm cihazlardan toplanan yazılımların normalize edilerek tekilleştirildiği merkezi SAM kataloğu."""

    __tablename__ = "software_catalog"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    normalized_key: Mapped[str] = mapped_column(String(400), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    normalized_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    version: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    publisher: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    category: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)

    # Uyumluluk sınıflandırması: UNCLASSIFIED, WHITELIST, BLACKLIST, MANDATORY
    classification: Mapped[str] = mapped_column(String(24), default="UNCLASSIFIED", nullable=False, index=True)
    install_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    is_os_component: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    asset_installs: Mapped[list["AssetSoftware"]] = relationship(
        "AssetSoftware", back_populates="catalog", cascade="all, delete-orphan"
    )
    licenses: Mapped[list["SoftwareLicense"]] = relationship(
        "SoftwareLicense", back_populates="catalog"
    )


class AssetSoftware(Base):
    """Varlık <-> Merkezi Yazılım Kataloğu (SoftwareCatalog) Çoka-Çok ilişki tablosu."""

    __tablename__ = "asset_software"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    catalog_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("software_catalog.id", ondelete="CASCADE"), nullable=False, index=True
    )
    installed_name: Mapped[str] = mapped_column(String(255), nullable=False)
    installed_version: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    publisher: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    install_date: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    size_kb: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    source: Mapped[str] = mapped_column(String(32), default="win_registry", nullable=False)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    asset: Mapped["Asset"] = relationship("Asset", back_populates="asset_software_links")
    catalog: Mapped["SoftwareCatalog"] = relationship("SoftwareCatalog", back_populates="asset_installs")

    __table_args__ = (
        Index("ix_asset_software_asset_catalog", "asset_id", "catalog_id", unique=True),
    )


class SoftwareLicense(Base):
    """Satın alınan yazılım lisans havuzu ve uyumluluk takibi."""

    __tablename__ = "software_licenses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    catalog_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("software_catalog.id", ondelete="SET NULL"), nullable=True, index=True
    )
    software_name_pattern: Mapped[str] = mapped_column(String(255), nullable=False)
    match_mode: Mapped[str] = mapped_column(String(24), default="catalog", nullable=False)  # catalog, name_contains
    vendor: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    # OEM, Volume, Subscription, Perpetual, Freeware
    license_type: Mapped[str] = mapped_column(String(32), default="Volume", nullable=False)
    purchased_seats: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    cost_per_seat: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    total_cost: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    currency: Mapped[str] = mapped_column(String(8), default="TRY", nullable=False)
    license_key_encrypted: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    purchase_date: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    expiration_date: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    catalog: Mapped[Optional["SoftwareCatalog"]] = relationship("SoftwareCatalog", back_populates="licenses")
