from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.credential import Credential
from app.schemas.credential import CredentialCreate, CredentialOut, CredentialUpdate
from app.services.crypto import get_crypto_service

router = APIRouter(prefix="/api/credentials", tags=["Credentials"])


def _to_out(cred: Credential) -> CredentialOut:
    return CredentialOut(
        id=cred.id,
        name=cred.name,
        protocol=cred.protocol,
        description=cred.description,
        ip_scope_cidr=cred.ip_scope_cidr,
        username=cred.username,
        domain=cred.domain,
        port=cred.port,
        auth_type=cred.auth_type,
        snmp_v3_auth_proto=cred.snmp_v3_auth_proto,
        snmp_v3_priv_proto=cred.snmp_v3_priv_proto,
        priority=cred.priority,
        is_active=cred.is_active,
        has_secret=bool(cred.secret_encrypted),
        has_ssh_key=bool(cred.ssh_key_encrypted),
        has_snmp_v3_auth_key=bool(cred.snmp_v3_auth_key_encrypted),
        has_snmp_v3_priv_key=bool(cred.snmp_v3_priv_key_encrypted),
        secret_mask="••••••••" if (cred.secret_encrypted or cred.ssh_key_encrypted or cred.snmp_v3_auth_key_encrypted) else "",
        created_at=cred.created_at,
        updated_at=cred.updated_at,
    )


@router.get("", response_model=list[CredentialOut])
def list_credentials(db: Session = Depends(get_db)):
    creds = db.query(Credential).order_by(Credential.priority.asc(), Credential.id.asc()).all()
    return [_to_out(c) for c in creds]


@router.post("", response_model=CredentialOut, status_code=201)
def create_credential(payload: CredentialCreate, db: Session = Depends(get_db)):
    if db.query(Credential).filter(Credential.name == payload.name).first():
        raise HTTPException(status_code=409, detail="Bu isimde bir kimlik profili zaten mevcut.")

    crypto = get_crypto_service()
    default_ports = {"winrm": 5985, "wmi_rpc": 135, "ssh": 22, "snmp_v2c": 161, "snmp_v3": 161}

    cred = Credential(
        name=payload.name,
        protocol=payload.protocol,
        description=payload.description,
        ip_scope_cidr=payload.ip_scope_cidr,
        username=payload.username,
        domain=payload.domain,
        port=payload.port or default_ports.get(payload.protocol),
        auth_type=payload.auth_type,
        secret_encrypted=crypto.encrypt(payload.secret),
        ssh_key_encrypted=crypto.encrypt(payload.ssh_private_key),
        ssh_passphrase_encrypted=crypto.encrypt(payload.ssh_passphrase),
        snmp_v3_auth_proto=payload.snmp_v3_auth_proto,
        snmp_v3_auth_key_encrypted=crypto.encrypt(payload.snmp_v3_auth_key),
        snmp_v3_priv_proto=payload.snmp_v3_priv_proto,
        snmp_v3_priv_key_encrypted=crypto.encrypt(payload.snmp_v3_priv_key),
        priority=payload.priority,
        is_active=payload.is_active,
    )
    db.add(cred)
    db.commit()
    db.refresh(cred)
    return _to_out(cred)


@router.patch("/{cred_id}", response_model=CredentialOut)
def update_credential(cred_id: int, payload: CredentialUpdate, db: Session = Depends(get_db)):
    cred = db.query(Credential).filter(Credential.id == cred_id).first()
    if not cred:
        raise HTTPException(status_code=404, detail="Kimlik profili bulunamadı.")

    crypto = get_crypto_service()
    data = payload.model_dump(exclude_unset=True)

    secret_map = {
        "secret": "secret_encrypted",
        "ssh_private_key": "ssh_key_encrypted",
        "ssh_passphrase": "ssh_passphrase_encrypted",
        "snmp_v3_auth_key": "snmp_v3_auth_key_encrypted",
        "snmp_v3_priv_key": "snmp_v3_priv_key_encrypted",
    }
    for plain_key, enc_col in secret_map.items():
        if plain_key in data:
            val = data.pop(plain_key)
            if val is not None and val != "":
                setattr(cred, enc_col, crypto.encrypt(val))

    for field, val in data.items():
        setattr(cred, field, val)

    db.commit()
    db.refresh(cred)
    return _to_out(cred)


@router.delete("/{cred_id}", status_code=204)
def delete_credential(cred_id: int, db: Session = Depends(get_db)):
    cred = db.query(Credential).filter(Credential.id == cred_id).first()
    if not cred:
        raise HTTPException(status_code=404, detail="Kimlik profili bulunamadı.")
    db.delete(cred)
    db.commit()
    return Response(status_code=204)

