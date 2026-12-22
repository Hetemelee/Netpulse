from datetime import datetime
from typing import Any, Optional
from pydantic import BaseModel, ConfigDict, Field


class NetworkInterfaceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: Optional[str] = None
    mac_address: Optional[str] = None
    ip_address: Optional[str] = None
    subnet_mask: Optional[str] = None
    gateway: Optional[str] = None
    speed_mbps: Optional[int] = None
    admin_status: Optional[str] = None
    oper_status: Optional[str] = None
    is_dhcp: Optional[bool] = None
    dns_servers: list[str] = Field(default_factory=list)


class InstalledSoftwareOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    version: Optional[str] = None
    publisher: Optional[str] = None
    install_date: Optional[str] = None
    size_kb: Optional[int] = None
    source: str


class AssetSummaryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ip_address: str
    hostname: Optional[str] = None
    fqdn: Optional[str] = None
    mac_address: Optional[str] = None
    vendor: Optional[str] = None
    device_type: str
    os_name: Optional[str] = None
    os_version: Optional[str] = None
    manufacturer: Optional[str] = None
    model: Optional[str] = None
    cpu_model: Optional[str] = None
    cpu_cores: Optional[int] = None
    ram_bytes: Optional[int] = None
    status: str
    latency_ms: Optional[float] = None
    open_ports: list[int] = Field(default_factory=list)
    audit_method: Optional[str] = None
    last_audit_status: str
    last_audit_error: Optional[str] = None
    last_seen_at: datetime
    last_audited_at: Optional[datetime] = None
    software_count: int = 0
    interface_count: int = 0
    ad_ou_id: Optional[int] = None
    ad_ou_path: Optional[str] = None
    logged_in_user: Optional[str] = None
    os_license_status: Optional[str] = None
    is_locked: bool = False


class AssetDetailOut(AssetSummaryOut):
    os_arch: Optional[str] = None
    serial_number: Optional[str] = None
    bios_serial: Optional[str] = None
    motherboard_serial: Optional[str] = None
    ram_slots: list[dict[str, Any]] = Field(default_factory=list)
    gpu_info: list[dict[str, Any]] = Field(default_factory=list)
    windows_product_key_masked: Optional[str] = None
    local_admins: list[Any] = Field(default_factory=list)
    antivirus_status: dict[str, Any] = Field(default_factory=dict)
    printer_info: dict[str, Any] = Field(default_factory=dict)
    ad_domain_id: Optional[int] = None
    ad_distinguished_name: Optional[str] = None
    ad_last_logon: Optional[datetime] = None
    last_snapshot_at: Optional[datetime] = None
    uptime_seconds: Optional[int] = None
    port_banners: dict[str, Any] = Field(default_factory=dict)
    disks: list[dict[str, Any]] = Field(default_factory=list)
    services: list[dict[str, Any]] = Field(default_factory=list)
    local_users: list[dict[str, Any]] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    notes: Optional[str] = None
    first_seen_at: datetime
    interfaces: list[NetworkInterfaceOut] = Field(default_factory=list)
    software: list[InstalledSoftwareOut] = Field(default_factory=list)


class AssetUpdateIn(BaseModel):
    hostname: Optional[str] = None
    device_type: Optional[str] = None
    notes: Optional[str] = None
    tags: Optional[list[str]] = None
    is_locked: Optional[bool] = None


class DiscoveryAlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    asset_id: Optional[int] = None
    severity: str
    category: str
    title: str
    message: str
    is_acknowledged: bool
    created_at: datetime


class DashboardStatsOut(BaseModel):
    total_assets: int
    online_assets: int
    offline_assets: int
    audited_assets: int
    total_software_records: int
    unacknowledged_alerts: int
    critical_changes_count: int = 0
    over_licensed_count: int = 0
    blacklist_detections_count: int = 0
    ad_ou_count: int = 0
    os_distribution: list[dict[str, Any]]
    device_type_distribution: list[dict[str, Any]]
    vendor_distribution: list[dict[str, Any]]
    recent_alerts: list[DiscoveryAlertOut]
    recent_scans: list[dict[str, Any]]


class AssetImportIn(BaseModel):
    format: str = Field(default="auto", pattern="^(auto|json|csv|xlsx|db)$")
    filename: Optional[str] = Field(default=None, max_length=255)
    content_text: Optional[str] = None
    content_base64: Optional[str] = None
    default_status: str = Field(default="online", pattern="^(online|offline)$")


class AssetImportOut(BaseModel):
    detected_format: str
    imported: int
    updated: int
    skipped: int
    total_assets: int
    errors: list[str] = Field(default_factory=list)


class SystemInfoOut(BaseModel):
    app_name: str
    app_version: str
    app_root: str
    db_path: str
    db_size_bytes: int
    is_portable_frozen: bool
    asset_count: int
    local_subnets: list[dict[str, str]] = Field(default_factory=list)
