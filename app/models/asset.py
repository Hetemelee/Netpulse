from datetime import datetime
from typing import TYPE_CHECKING, Optional
from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.types import JSONB_COMPAT, utcnow

if TYPE_CHECKING:
    from app.models.active_directory import ADDomainConfig, ADOrganizationalUnit, ScanQueueItem
    from app.models.sam import AssetSoftware
    from app.models.snapshot import AssetChangeLog, AssetSnapshot


class Asset(Base):
    """Keşfedilen ve ajan-bağımsız denetlenen BT varlıklarının ana tablosu."""

    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ip_address: Mapped[str] = mapped_column(String(45), unique=True, nullable=False, index=True)
    hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    fqdn: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    mac_address: Mapped[Optional[str]] = mapped_column(String(32), nullable=True, index=True)
    vendor: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)

    # Otomatik taramalarda isim veya tip değişikliğine karşı koruma kilidi
    is_locked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)

    # Sınıflandırma: windows_server, windows_pc, linux_server, macos, network_device, printer, storage, unknown
    device_type: Mapped[str] = mapped_column(String(50), default="unknown", nullable=False, index=True)
    os_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    os_version: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    os_arch: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)

    # Donanım özeti ve derin WinRM/SSH/SNMP envanteri
    manufacturer: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    model: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    serial_number: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    bios_serial: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    motherboard_serial: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    cpu_model: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    cpu_cores: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    ram_bytes: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    ram_slots: Mapped[list] = mapped_column(JSONB_COMPAT, default=list, nullable=False)
    gpu_info: Mapped[list] = mapped_column(JSONB_COMPAT, default=list, nullable=False)
    uptime_seconds: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)

    # Lisans, oturum ve güvenlik telemetrisi
    windows_product_key_encrypted: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    windows_product_key_masked: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    os_license_status: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    logged_in_user: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    local_admins: Mapped[list] = mapped_column(JSONB_COMPAT, default=list, nullable=False)
    antivirus_status: Mapped[dict] = mapped_column(JSONB_COMPAT, default=dict, nullable=False)
    printer_info: Mapped[dict] = mapped_column(JSONB_COMPAT, default=dict, nullable=False)

    # Active Directory / LDAP eşlemesi
    ad_domain_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("ad_domain_configs.id", ondelete="SET NULL"), nullable=True, index=True
    )
    ad_ou_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("ad_organizational_units.id", ondelete="SET NULL"), nullable=True, index=True
    )
    ad_distinguished_name: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    ad_last_logon: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    # Durum ve ağ keşfi bilgileri
    status: Mapped[str] = mapped_column(String(20), default="online", nullable=False, index=True)
    latency_ms: Mapped[Optional[float]] = mapped_column(nullable=True)
    open_ports: Mapped[list] = mapped_column(JSONB_COMPAT, default=list, nullable=False)
    port_banners: Mapped[dict] = mapped_column(JSONB_COMPAT, default=dict, nullable=False)
    disks: Mapped[list] = mapped_column(JSONB_COMPAT, default=list, nullable=False)
    services: Mapped[list] = mapped_column(JSONB_COMPAT, default=list, nullable=False)
    local_users: Mapped[list] = mapped_column(JSONB_COMPAT, default=list, nullable=False)
    tags: Mapped[list] = mapped_column(JSONB_COMPAT, default=list, nullable=False)

    # Denetim meta verisi
    audit_method: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    last_audit_status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    last_audit_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_audited_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_snapshot_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    # İlişkiler
    interfaces: Mapped[list["NetworkInterface"]] = relationship(
        "NetworkInterface", back_populates="asset", cascade="all, delete-orphan", lazy="selectin"
    )
    software: Mapped[list["InstalledSoftware"]] = relationship(
        "InstalledSoftware", back_populates="asset", cascade="all, delete-orphan", lazy="selectin"
    )
    alerts: Mapped[list["DiscoveryAlert"]] = relationship(
        "DiscoveryAlert", back_populates="asset", cascade="all, delete-orphan"
    )
    ad_domain: Mapped[Optional["ADDomainConfig"]] = relationship("ADDomainConfig", back_populates="assets")
    ad_ou: Mapped[Optional["ADOrganizationalUnit"]] = relationship("ADOrganizationalUnit", back_populates="assets")
    snapshots: Mapped[list["AssetSnapshot"]] = relationship(
        "AssetSnapshot", back_populates="asset", cascade="all, delete-orphan", order_by="AssetSnapshot.id.desc()"
    )
    change_logs: Mapped[list["AssetChangeLog"]] = relationship(
        "AssetChangeLog", back_populates="asset", cascade="all, delete-orphan", order_by="AssetChangeLog.id.desc()"
    )
    asset_software_links: Mapped[list["AssetSoftware"]] = relationship(
        "AssetSoftware", back_populates="asset", cascade="all, delete-orphan"
    )
    queue_items: Mapped[list["ScanQueueItem"]] = relationship(
        "ScanQueueItem", back_populates="asset", cascade="all, delete-orphan"
    )


class NetworkInterface(Base):
    """Varlıklara ait ağ arayüzleri ve SNMP port tablosu."""

    __tablename__ = "network_interfaces"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    mac_address: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    subnet_mask: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    gateway: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    speed_mbps: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    admin_status: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    oper_status: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    is_dhcp: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    dns_servers: Mapped[list] = mapped_column(JSONB_COMPAT, default=list, nullable=False)

    asset: Mapped["Asset"] = relationship("Asset", back_populates="interfaces")


class InstalledSoftware(Base):
    """Windows Registry / Linux dpkg-rpm üzerinden toplanan ham kurulu yazılımlar."""

    __tablename__ = "installed_software"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    version: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    publisher: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    install_date: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    size_kb: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    source: Mapped[str] = mapped_column(String(32), default="registry", nullable=False)

    asset: Mapped["Asset"] = relationship("Asset", back_populates="software")

    __table_args__ = (
        Index("ix_installed_software_asset_name", "asset_id", "name"),
    )


class DiscoveryAlert(Base):
    """Keşif ve envanter değişikliği uyarıları."""

    __tablename__ = "discovery_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asset_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("assets.id", ondelete="CASCADE"), nullable=True, index=True
    )
    severity: Mapped[str] = mapped_column(String(20), default="info", nullable=False)  # info, warning, critical
    category: Mapped[str] = mapped_column(String(50), default="new_asset", nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    is_acknowledged: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    asset: Mapped[Optional["Asset"]] = relationship("Asset", back_populates="alerts")
