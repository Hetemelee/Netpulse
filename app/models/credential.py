from datetime import datetime, timezone
from typing import Optional
from sqlalchemy import Boolean, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Credential(Base):
    """Fernet ile şifrelenmiş ajan-bağımsız tarama kimlik bilgileri."""

    __tablename__ = "credentials"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    # winrm, ssh, snmp_v2c, snmp_v3
    protocol: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    description: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    # IP aralığı eşlemesi (Örn: 192.168.10.0/24). Boş ise tüm alt ağlarda kullanılabilir.
    ip_scope_cidr: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)

    # Ortak alanlar
    username: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    domain: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    auth_type: Mapped[str] = mapped_column(String(32), default="password", nullable=False)  # password, ssh_key, ntlm, basic, usm

    # Şifreli gizli alanlar (Hiçbir zaman düz metin saklanmaz!)
    secret_encrypted: Mapped[Optional[str]] = mapped_column(Text, nullable=True)  # Parola veya SNMP v2c community string
    ssh_key_encrypted: Mapped[Optional[str]] = mapped_column(Text, nullable=True)  # SSH Private Key (PEM/OpenSSH)
    ssh_passphrase_encrypted: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # SNMP v3 USM parametreleri
    snmp_v3_auth_proto: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)  # SHA, MD5, SHA256
    snmp_v3_auth_key_encrypted: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    snmp_v3_priv_proto: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)  # AES, DES, AES256
    snmp_v3_priv_key_encrypted: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    priority: Mapped[int] = mapped_column(Integer, default=100, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

