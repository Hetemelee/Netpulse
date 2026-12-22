from datetime import datetime
from typing import Any, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field


SoftwareClassification = Literal["UNCLASSIFIED", "WHITELIST", "BLACKLIST", "MANDATORY"]
LicenseType = Literal["OEM", "Volume", "Subscription", "Perpetual", "Freeware", "OpenSource"]
LicenseMatchMode = Literal["catalog", "name_contains"]


class SoftwareCatalogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    normalized_key: str
    name: str
    normalized_name: str
    version: Optional[str] = None
    publisher: Optional[str] = None
    category: Optional[str] = None
    classification: str
    install_count: int
    is_os_component: bool
    notes: Optional[str] = None
    updated_at: datetime


class SoftwareClassificationIn(BaseModel):
    classification: SoftwareClassification
    category: Optional[str] = None
    notes: Optional[str] = None


class SoftwareLicenseCreate(BaseModel):
    catalog_id: Optional[int] = None
    software_name_pattern: str = Field(..., min_length=2, max_length=255)
    match_mode: LicenseMatchMode = "catalog"
    vendor: Optional[str] = Field(default=None, max_length=255)
    license_type: LicenseType = "Volume"
    purchased_seats: int = Field(..., ge=1, le=1_000_000)
    cost_per_seat: Optional[float] = Field(default=None, ge=0)
    total_cost: Optional[float] = Field(default=None, ge=0)
    currency: str = Field(default="TRY", max_length=8)
    license_key: Optional[str] = None
    purchase_date: Optional[datetime] = None
    expiration_date: Optional[datetime] = None
    notes: Optional[str] = None


class SoftwareLicenseUpdate(BaseModel):
    catalog_id: Optional[int] = None
    software_name_pattern: Optional[str] = Field(default=None, min_length=2, max_length=255)
    match_mode: Optional[LicenseMatchMode] = None
    vendor: Optional[str] = None
    license_type: Optional[LicenseType] = None
    purchased_seats: Optional[int] = Field(default=None, ge=1, le=1_000_000)
    cost_per_seat: Optional[float] = Field(default=None, ge=0)
    total_cost: Optional[float] = Field(default=None, ge=0)
    currency: Optional[str] = None
    license_key: Optional[str] = None
    purchase_date: Optional[datetime] = None
    expiration_date: Optional[datetime] = None
    notes: Optional[str] = None


class SoftwareLicenseOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    catalog_id: Optional[int] = None
    software_name_pattern: str
    match_mode: str
    vendor: Optional[str] = None
    license_type: str
    purchased_seats: int
    installed_seats: int = 0
    available_seats: int = 0
    compliance_status: str = "COMPLIANT"  # COMPLIANT, OVER_LICENSED, EXPIRING_SOON, EXPIRED
    cost_per_seat: Optional[float] = None
    total_cost: Optional[float] = None
    currency: str
    has_license_key: bool = False
    purchase_date: Optional[datetime] = None
    expiration_date: Optional[datetime] = None
    notes: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class ComplianceViolationAssetOut(BaseModel):
    asset_id: int
    ip_address: str
    hostname: Optional[str] = None
    device_type: str
    logged_in_user: Optional[str] = None
    software_names: list[str] = Field(default_factory=list)


class ComplianceReportOut(BaseModel):
    total_catalog_software: int
    total_licenses: int
    over_licensed_count: int
    expiring_soon_count: int
    whitelist_count: int
    blacklist_software_count: int
    mandatory_software_count: int
    total_license_spend: float
    over_licensed_items: list[SoftwareLicenseOut] = Field(default_factory=list)
    expiring_items: list[SoftwareLicenseOut] = Field(default_factory=list)
    blacklisted_detections: list[ComplianceViolationAssetOut] = Field(default_factory=list)
    missing_mandatory_assets: list[ComplianceViolationAssetOut] = Field(default_factory=list)
    summary_notes: list[str] = Field(default_factory=list)
