import time
from dataclasses import dataclass, field
from typing import Any, Optional

from app.scanners.linux_auditor import audit_linux_host
from app.scanners.snmp_auditor import audit_snmp_host
from app.scanners.windows_auditor import audit_windows_host, audit_windows_rpc_fallback
from app.services.credential_matcher import ResolvedCredential


@dataclass
class ProtocolAttempt:
    protocol: str
    credential_name: str
    success: bool
    duration_ms: float
    error: Optional[str] = None


@dataclass
class CollectionOutcome:
    audit_data: Optional[dict[str, Any]] = None
    audit_error: Optional[str] = None
    method_used: Optional[str] = None
    attempts: list[ProtocolAttempt] = field(default_factory=list)


class CollectorManager:
    """
    Çoklu Protokol Ajan-Bağımsız Veri Toplama Orkestratörü:
    - Windows: Birincil pywinrm (5985/5986) -> Zaman aşımı/bağlantı hatasında yedek WMI/RPC & SMB (135/445)
    - Linux / macOS: paramiko SSH (Port 22)
    - Ağ Cihazları & Yazıcılar: pysnmp (SNMP v3 / v2c)
    Kimlik doğrulama hataları, kapalı portlar ve zaman aşımlarında protokoller arası otomatik geçiş yapar.
    """

    async def collect(
        self,
        ip: str,
        open_ports: list[int],
        device_type: str,
        creds: list[ResolvedCredential],
        timeout_sec: int = 20,
    ) -> CollectionOutcome:
        port_set = set(open_ports or [])
        attempts: list[ProtocolAttempt] = []
        errors: list[str] = []

        # 1. Windows Stratejisi: WinRM (5985/5986) -> Otomatik Yedek WMI/RPC/SMB (135/445)
        winrm_creds = [c for c in creds if c.protocol == "winrm"]
        explicit_wmi_creds = [c for c in creds if c.protocol == "wmi_rpc"]
        should_try_windows = bool(winrm_creds or explicit_wmi_creds) and (
            bool(port_set & {5985, 5986, 135, 445, 3389}) or device_type.startswith("windows")
        )

        if should_try_windows:
            for cred in winrm_creds:
                if not cred.username or not cred.secret:
                    continue

                # 1a. Birincil WinRM denemesi (açık porta veya profil portuna göre)
                winrm_ports_to_try: list[int] = []
                if cred.port:
                    winrm_ports_to_try.append(cred.port)
                else:
                    if 5986 in port_set and 5985 not in port_set:
                        winrm_ports_to_try = [5986, 5985]
                    else:
                        winrm_ports_to_try = [5985]

                auth_rejected = False
                for w_port in winrm_ports_to_try:
                    t0 = time.perf_counter()
                    try:
                        data = await audit_windows_host(
                            ip_address=ip,
                            username=cred.username,
                            password=cred.secret,
                            domain=cred.domain,
                            port=w_port,
                            auth_type=cred.auth_type,
                            timeout_sec=timeout_sec,
                        )
                        attempts.append(
                            ProtocolAttempt(
                                protocol=f"winrm:{w_port}",
                                credential_name=cred.name,
                                success=True,
                                duration_ms=round((time.perf_counter() - t0) * 1000, 1),
                            )
                        )
                        data["collection_attempts"] = [a.__dict__ for a in attempts]
                        return CollectionOutcome(
                            audit_data=data,
                            audit_error=None,
                            method_used=data.get("audit_method", "winrm"),
                            attempts=attempts,
                        )
                    except PermissionError as exc:
                        # Parola hatalıysa farklı port/fallback yerine sonraki kimliğe geç
                        msg = f"WinRM ({cred.name}): {exc}"
                        errors.append(msg)
                        attempts.append(
                            ProtocolAttempt(
                                protocol=f"winrm:{w_port}",
                                credential_name=cred.name,
                                success=False,
                                duration_ms=round((time.perf_counter() - t0) * 1000, 1),
                                error=str(exc),
                            )
                        )
                        auth_rejected = True
                        break
                    except Exception as exc:
                        msg = f"WinRM:{w_port} ({cred.name}): {exc}"
                        errors.append(msg)
                        attempts.append(
                            ProtocolAttempt(
                                protocol=f"winrm:{w_port}",
                                credential_name=cred.name,
                                success=False,
                                duration_ms=round((time.perf_counter() - t0) * 1000, 1),
                                error=str(exc),
                            )
                        )

                if auth_rejected:
                    continue

                # 1b. WinRM başarısızsa (kapalı port/zaman aşımı) otomatik WMI/RPC & SMB fallback
                if port_set & {135, 445} or device_type.startswith("windows") or not port_set:
                    t0 = time.perf_counter()
                    try:
                        data = await audit_windows_rpc_fallback(
                            ip_address=ip,
                            username=cred.username,
                            password=cred.secret,
                            domain=cred.domain,
                            timeout_sec=min(timeout_sec, 18),
                        )
                        attempts.append(
                            ProtocolAttempt(
                                protocol="wmi_rpc",
                                credential_name=cred.name,
                                success=True,
                                duration_ms=round((time.perf_counter() - t0) * 1000, 1),
                            )
                        )
                        data["collection_attempts"] = [a.__dict__ for a in attempts]
                        return CollectionOutcome(
                            audit_data=data,
                            audit_error=None,
                            method_used=data.get("audit_method", "wmi_rpc"),
                            attempts=attempts,
                        )
                    except Exception as exc:
                        errors.append(f"WMI/RPC Fallback ({cred.name}): {exc}")
                        attempts.append(
                            ProtocolAttempt(
                                protocol="wmi_rpc",
                                credential_name=cred.name,
                                success=False,
                                duration_ms=round((time.perf_counter() - t0) * 1000, 1),
                                error=str(exc),
                            )
                        )

            # 1c. Doğrudan WMI/RPC kimlik profili tanımlandıysa doğrudan RPC/SMB ile dene
            for cred in explicit_wmi_creds:
                if not cred.username or not cred.secret:
                    continue
                t0 = time.perf_counter()
                try:
                    data = await audit_windows_rpc_fallback(
                        ip_address=ip,
                        username=cred.username,
                        password=cred.secret,
                        domain=cred.domain,
                        timeout_sec=min(timeout_sec, 18),
                    )
                    attempts.append(
                        ProtocolAttempt(
                            protocol="wmi_rpc",
                            credential_name=cred.name,
                            success=True,
                            duration_ms=round((time.perf_counter() - t0) * 1000, 1),
                        )
                    )
                    data["collection_attempts"] = [a.__dict__ for a in attempts]
                    return CollectionOutcome(
                        audit_data=data,
                        audit_error=None,
                        method_used=data.get("audit_method", "wmi_rpc"),
                        attempts=attempts,
                    )
                except Exception as exc:
                    errors.append(f"WMI/RPC ({cred.name}): {exc}")
                    attempts.append(
                        ProtocolAttempt(
                            protocol="wmi_rpc",
                            credential_name=cred.name,
                            success=False,
                            duration_ms=round((time.perf_counter() - t0) * 1000, 1),
                            error=str(exc),
                        )
                    )

        # 2. Linux / macOS Stratejisi: SSH (Paramiko)
        ssh_creds = [c for c in creds if c.protocol == "ssh"]
        if ssh_creds and (22 in port_set or device_type in ("linux_server", "macos")):
            for cred in ssh_creds:
                if not cred.username:
                    continue
                t0 = time.perf_counter()
                try:
                    data = await audit_linux_host(
                        ip_address=ip,
                        username=cred.username,
                        password=cred.secret,
                        ssh_private_key=cred.ssh_private_key,
                        ssh_passphrase=cred.ssh_passphrase,
                        port=cred.port or 22,
                        timeout_sec=timeout_sec,
                    )
                    attempts.append(
                        ProtocolAttempt(
                            protocol="ssh",
                            credential_name=cred.name,
                            success=True,
                            duration_ms=round((time.perf_counter() - t0) * 1000, 1),
                        )
                    )
                    data["collection_attempts"] = [a.__dict__ for a in attempts]
                    return CollectionOutcome(
                        audit_data=data,
                        audit_error=None,
                        method_used="ssh",
                        attempts=attempts,
                    )
                except Exception as exc:
                    errors.append(f"SSH ({cred.name}): {exc}")
                    attempts.append(
                        ProtocolAttempt(
                            protocol="ssh",
                            credential_name=cred.name,
                            success=False,
                            duration_ms=round((time.perf_counter() - t0) * 1000, 1),
                            error=str(exc),
                        )
                    )

        # 3. Ağ Cihazları / Yazıcı / Depolama veya Fallback için SNMP v3 / v2c
        snmp_creds = [c for c in creds if c.protocol in ("snmp_v2c", "snmp_v3")]
        is_net_dev = device_type in ("network_device", "Switch / Router / Firewall", "printer", "storage", "unknown")
        if not snmp_creds and (161 in port_set or device_type == "Switch / Router / Firewall"):
            # Varsayılan public SNMP v2c fallback'i ekle
            snmp_creds.append(
                ResolvedCredential(
                    id=0,
                    name="Default Public (Fallback)",
                    protocol="snmp_v2c",
                    secret="public",
                    port=161,
                )
            )

        if snmp_creds and (
            161 in port_set
            or is_net_dev
            or bool(errors)
            or (not winrm_creds and not explicit_wmi_creds and not ssh_creds)
        ):
            for cred in snmp_creds:
                t0 = time.perf_counter()
                try:
                    data = await audit_snmp_host(
                        ip_address=ip,
                        protocol=cred.protocol,
                        community=cred.secret,
                        username=cred.username,
                        auth_proto=cred.snmp_v3_auth_proto,
                        auth_key=cred.snmp_v3_auth_key,
                        priv_proto=cred.snmp_v3_priv_proto,
                        priv_key=cred.snmp_v3_priv_key,
                        port=cred.port or 161,
                        timeout_sec=min(timeout_sec, 6),
                    )
                    attempts.append(
                        ProtocolAttempt(
                            protocol=cred.protocol,
                            credential_name=cred.name,
                            success=True,
                            duration_ms=round((time.perf_counter() - t0) * 1000, 1),
                        )
                    )
                    data["collection_attempts"] = [a.__dict__ for a in attempts]
                    return CollectionOutcome(
                        audit_data=data,
                        audit_error=None,
                        method_used=cred.protocol,
                        attempts=attempts,
                    )
                except Exception as exc:
                    errors.append(f"{cred.protocol.upper()} ({cred.name}): {exc}")
                    attempts.append(
                        ProtocolAttempt(
                            protocol=cred.protocol,
                            credential_name=cred.name,
                            success=False,
                            duration_ms=round((time.perf_counter() - t0) * 1000, 1),
                            error=str(exc),
                        )
                    )

        if errors:
            return CollectionOutcome(
                audit_data=None,
                audit_error=" | ".join(errors[:3]),
                method_used="failed",
                attempts=attempts,
            )
        return CollectionOutcome(attempts=attempts)


_collector_manager = CollectorManager()


def get_collector_manager() -> CollectorManager:
    return _collector_manager
