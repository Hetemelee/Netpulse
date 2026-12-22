import ipaddress
from dataclasses import dataclass
from typing import Optional
from sqlalchemy.orm import Session

from app.models.credential import Credential
from app.services.crypto import get_crypto_service


@dataclass
class ResolvedCredential:
    id: int
    name: str
    protocol: str
    username: Optional[str] = None
    domain: Optional[str] = None
    port: Optional[int] = None
    auth_type: str = "password"
    secret: Optional[str] = None
    ssh_private_key: Optional[str] = None
    ssh_passphrase: Optional[str] = None
    snmp_v3_auth_proto: Optional[str] = None
    snmp_v3_auth_key: Optional[str] = None
    snmp_v3_priv_proto: Optional[str] = None
    snmp_v3_priv_key: Optional[str] = None


def _cidr_specificity(ip_str: str, scope_cidr: Optional[str]) -> tuple[bool, int]:
    """
    Hedef IP'nin kimlik bilgisinin CIDR kapsamına uyup uymadığını kontrol eder.
    Dönüş: (uyumlu_mu, prefix_uzunlugu) — yüksek prefix daha spesifik eşleşme demektir.
    """
    if not scope_cidr:
        return True, 0
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        net = ipaddress.ip_network(scope_cidr, strict=False)
        if ip_obj in net:
            return True, net.prefixlen
        return False, -1
    except ValueError:
        return False, -1


def resolve_credentials_for_ip(
    db: Session,
    ip_address: str,
    credential_ids: Optional[list[int]] = None,
    protocol: Optional[str] = None,
) -> list[ResolvedCredential]:
    """
    Verilen IP adresi ve isteğe bağlı protokol için uygun kimlik bilgilerini
    CIDR özgüllüğü ve öncelik sırasına göre çözer ve deşifre eder.
    """
    query = db.query(Credential).filter(Credential.is_active.is_(True))
    if credential_ids:
        query = query.filter(Credential.id.in_(credential_ids))
    if protocol:
        query = query.filter(Credential.protocol == protocol)

    candidates = query.all()
    matched: list[tuple[int, int, Credential]] = []

    for cred in candidates:
        fits, prefix_len = _cidr_specificity(ip_address, cred.ip_scope_cidr)
        if fits:
            # Daha spesifik CIDR (ör. /24 > /16 > genel) ve daha düşük priority değeri önce gelir
            matched.append((-prefix_len, cred.priority, cred))

    matched.sort(key=lambda item: (item[0], item[1], item[2].id))

    crypto = get_crypto_service()
    resolved: list[ResolvedCredential] = []
    for _, _, cred in matched:
        resolved.append(
            ResolvedCredential(
                id=cred.id,
                name=cred.name,
                protocol=cred.protocol,
                username=cred.username,
                domain=cred.domain,
                port=cred.port,
                auth_type=cred.auth_type,
                secret=crypto.decrypt(cred.secret_encrypted),
                ssh_private_key=crypto.decrypt(cred.ssh_key_encrypted),
                ssh_passphrase=crypto.decrypt(cred.ssh_passphrase_encrypted),
                snmp_v3_auth_proto=cred.snmp_v3_auth_proto,
                snmp_v3_auth_key=crypto.decrypt(cred.snmp_v3_auth_key_encrypted),
                snmp_v3_priv_proto=cred.snmp_v3_priv_proto,
                snmp_v3_priv_key=crypto.decrypt(cred.snmp_v3_priv_key_encrypted),
            )
        )
    return resolved

