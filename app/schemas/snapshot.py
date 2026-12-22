from datetime import datetime
from typing import Any, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field


ChangeType = Literal["ADDED", "REMOVED", "MODIFIED"]
ChangeSeverity = Literal["INFO", "WARNING", "CRITICAL"]


class AssetSnapshotOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    asset_id: int
    scan_job_id: Optional[int] = None
    snapshot_hash: str
    trigger_source: str
    inventory_data: dict[str, Any] = Field(default_factory=dict)
    hardware_summary: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class AssetChangeLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    asset_id: int
    asset_hostname: Optional[str] = None
    asset_ip: Optional[str] = None
    snapshot_id: Optional[int] = None
    previous_snapshot_id: Optional[int] = None
    category: str
    change_type: str
    severity: str
    field_name: str
    old_value: Optional[str] = None
    new_value: Optional[str] = None
    summary: str
    details: dict[str, Any] = Field(default_factory=dict)
    is_acknowledged: bool
    detected_at: datetime
