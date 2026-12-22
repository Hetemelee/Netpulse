import ipaddress
from datetime import datetime
from typing import Literal, Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator


ProtocolType = Literal["winrm", "wmi_rpc", "ssh", "snmp_v2c", "snmp_v3"]


class CredentialBase(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    protocol: ProtocolType
    description: Optional[str] = Field(default=None, max_length=255)
    ip_scope_cidr: Optional[str] = Field(default=None, max_length=64)
    username: Optional[str] = Field(default=None, max_length=128)
    domain: Optional[str] = Field(default=None, max_length=128)
    port: Optional[int] = Field(default=None, ge=1, le=65535)
    auth_type: str = Field(default="password", max_length=32)
    snmp_v3_auth_proto: Optional[str] = Field(default=None, max_length=32)
    snmp_v3_priv_proto: Optional[str] = Field(default=None, max_length=32)
    priority: int = Field(default=100, ge=1, le=1000)
    is_active: bool = True

    @field_validator("ip_scope_cidr")
    @classmethod
    def validate_cidr(cls, v: Optional[str]) -> Optional[str]:
        if v is None or v.strip() == "":
            return None
        net = ipaddress.ip_network(v.strip(), strict=False)
        return str(net)


class CredentialCreate(CredentialBase):
    secret: Optional[str] = Field(default=None, description="Parola veya SNMP v2c community string")
    ssh_private_key: Optional[str] = Field(default=None, description="PEM/OpenSSH özel anahtar içeriği")
    ssh_passphrase: Optional[str] = Field(default=None, description="SSH özel anahtar parolası")
    snmp_v3_auth_key: Optional[str] = Field(default=None)
    snmp_v3_priv_key: Optional[str] = Field(default=None)


class CredentialUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=128)
    description: Optional[str] = Field(default=None, max_length=255)
    ip_scope_cidr: Optional[str] = Field(default=None, max_length=64)
    username: Optional[str] = Field(default=None, max_length=128)
    domain: Optional[str] = Field(default=None, max_length=128)
    port: Optional[int] = Field(default=None, ge=1, le=65535)
    auth_type: Optional[str] = Field(default=None, max_length=32)
    secret: Optional[str] = None
    ssh_private_key: Optional[str] = None
    ssh_passphrase: Optional[str] = None
    snmp_v3_auth_proto: Optional[str] = None
    snmp_v3_auth_key: Optional[str] = None
    snmp_v3_priv_proto: Optional[str] = None
    snmp_v3_priv_key: Optional[str] = None
    priority: Optional[int] = Field(default=None, ge=1, le=1000)
    is_active: Optional[bool] = None

    @field_validator("ip_scope_cidr")
    @classmethod
    def validate_cidr(cls, v: Optional[str]) -> Optional[str]:
        if v is None or v.strip() == "":
            return None
        net = ipaddress.ip_network(v.strip(), strict=False)
        return str(net)


class CredentialOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    protocol: str
    description: Optional[str] = None
    ip_scope_cidr: Optional[str] = None
    username: Optional[str] = None
    domain: Optional[str] = None
    port: Optional[int] = None
    auth_type: str
    snmp_v3_auth_proto: Optional[str] = None
    snmp_v3_priv_proto: Optional[str] = None
    priority: int
    is_active: bool
    has_secret: bool = False
    has_ssh_key: bool = False
    has_snmp_v3_auth_key: bool = False
    has_snmp_v3_priv_key: bool = False
    secret_mask: str = "••••••••"
    created_at: datetime
    updated_at: datetime

