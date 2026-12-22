import ipaddress
import re
from datetime import datetime
from typing import Any, Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator


class ScanOptions(BaseModel):
    enable_ping: bool = True
    enable_arp: bool = True
    enable_port_scan: bool = True
    enable_audit: bool = True
    fast_network_discovery: bool = False
    ports: Optional[list[int]] = None


class ScanJobCreate(BaseModel):
    name: str = Field(default="Ağ Keşif Taraması", min_length=2, max_length=128)
    target_cidr: str = Field(
        ...,
        min_length=3,
        max_length=512,
        examples=["192.168.1.0/24", "192.168.101.0/24, 192.168.1.0/24"],
    )
    credential_ids: list[int] = Field(default_factory=list)
    options: ScanOptions = Field(default_factory=ScanOptions)

    @field_validator("target_cidr")
    @classmethod
    def validate_target_cidr(cls, value: str) -> str:
        raw = value.strip()
        tokens = [t.strip() for t in re.split(r"[,;\s\n\r]+", raw) if t.strip()]
        if not tokens:
            raise ValueError("Lütfen en az bir geçerli IP veya CIDR aralığı girin.")

        normalized_nets: list[str] = []
        total_addresses = 0

        for token in tokens:
            try:
                net = ipaddress.ip_network(token, strict=False)
                total_addresses += net.num_addresses
                normalized_nets.append(str(net))
            except ValueError as exc:
                raise ValueError(f"Geçersiz IP/CIDR aralığı '{token}': {exc}") from exc

        if total_addresses > 8192:
            raise ValueError(
                f"Toplam hedef aralık çok büyük ({total_addresses} adres). En fazla 8192 IP taranabilir."
            )
        return ", ".join(normalized_nets)


class ScanLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    scan_job_id: int
    level: str
    target_ip: Optional[str] = None
    message: str
    created_at: datetime


class ScanJobOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    target_cidr: str
    status: str
    total_hosts: int
    scanned_hosts: int
    online_hosts: int
    audited_hosts: int
    progress_pct: float
    credential_ids: list[int] = Field(default_factory=list)
    options: dict[str, Any] = Field(default_factory=dict)
    error_summary: Optional[str] = None
    created_at: datetime
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None

