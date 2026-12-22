from datetime import datetime
from typing import Optional
from pydantic import BaseModel, ConfigDict, Field


class ADDomainCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    domain_fqdn: str = Field(..., min_length=3, max_length=255)
    dc_host: str = Field(..., min_length=2, max_length=255)
    port: int = Field(default=389, ge=1, le=65535)
    use_ssl: bool = False
    base_dn: str = Field(..., min_length=3, max_length=512)
    bind_username: str = Field(..., min_length=1, max_length=255)
    bind_password: str = Field(..., min_length=1)
    auto_enqueue_scans: bool = True
    is_active: bool = True


class ADDomainUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=128)
    domain_fqdn: Optional[str] = None
    dc_host: Optional[str] = None
    port: Optional[int] = Field(default=None, ge=1, le=65535)
    use_ssl: Optional[bool] = None
    base_dn: Optional[str] = None
    bind_username: Optional[str] = None
    bind_password: Optional[str] = None
    auto_enqueue_scans: Optional[bool] = None
    is_active: Optional[bool] = None


class ADDomainOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    domain_fqdn: str
    dc_host: str
    port: int
    use_ssl: bool
    base_dn: str
    bind_username: str
    password_mask: str = "••••••••"
    auto_enqueue_scans: bool
    is_active: bool
    last_sync_at: Optional[datetime] = None
    last_sync_status: str
    last_sync_summary: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class ADOrganizationalUnitOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    domain_id: Optional[int] = None
    parent_id: Optional[int] = None
    name: str
    distinguished_name: str
    canonical_path: str
    depth: int
    asset_count: int = 0


class ADSyncResultOut(BaseModel):
    domain_id: int
    domain_fqdn: str
    discovered_computers: int
    created_assets: int
    updated_assets: int
    ou_count: int
    queued_scans: int
    sync_status: str
    message: str


class ScanQueueItemOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    asset_id: Optional[int] = None
    domain_id: Optional[int] = None
    target_host: str
    ip_address: Optional[str] = None
    hostname: Optional[str] = None
    source: str
    priority: int
    status: str
    attempts: int
    last_error: Optional[str] = None
    scheduled_at: datetime
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
