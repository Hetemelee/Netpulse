import asyncio
from typing import Any, Optional

from app.scanners.oui_lookup import normalize_mac


SYS_OIDS = {
    "1.3.6.1.2.1.1.1.0": "sysDescr",
    "1.3.6.1.2.1.1.2.0": "sysObjectID",
    "1.3.6.1.2.1.1.3.0": "sysUpTime",
    "1.3.6.1.2.1.1.4.0": "sysContact",
    "1.3.6.1.2.1.1.5.0": "sysName",
    "1.3.6.1.2.1.1.6.0": "sysLocation",
    "1.3.6.1.2.1.2.1.0": "ifNumber",
    "1.3.6.1.2.1.4.1.0": "ipForwarding",
}

IF_STATUS_MAP = {
    "1": "up",
    "2": "down",
    "3": "testing",
    "4": "unknown",
    "5": "dormant",
    "6": "notPresent",
    "7": "lowerLayerDown",
}


def _extract_vendor_from_sysdescr(sys_descr: str) -> Optional[str]:
    low = sys_descr.lower()
    for key, vendor in (
        ("cisco", "Cisco Systems"),
        ("fortinet", "Fortinet"),
        ("fortigate", "Fortinet"),
        ("watchguard", "WatchGuard Technologies"),
        ("ruijie", "Ruijie Networks"),
        ("mikrotik", "MikroTik"),
        ("routeros", "MikroTik"),
        ("juniper", "Juniper Networks"),
        ("aruba", "Aruba / HPE"),
        ("procurve", "Hewlett Packard Enterprise"),
        ("ubiquiti", "Ubiquiti Inc."),
        ("zyxel", "Zyxel Communications"),
        ("draytek", "DrayTek"),
        ("tp-link", "TP-Link"),
        ("omada", "TP-Link Omada"),
        ("huawei", "Huawei Technologies"),
        ("palo alto", "Palo Alto Networks"),
        ("sonicwall", "SonicWALL"),
        ("sophos", "Sophos"),
        ("kyocera", "KYOCERA"),
        ("hp ", "HP Inc."),
        ("laserjet", "HP Inc."),
        ("ricoh", "Ricoh"),
        ("xerox", "Xerox"),
        ("synology", "Synology"),
        ("qnap", "QNAP"),
        ("linux", "Linux"),
        ("windows", "Microsoft"),
    ):
        if key in low:
            return vendor
    return None


def _build_auth_data(
    protocol: str,
    community: Optional[str] = None,
    username: Optional[str] = None,
    auth_proto: Optional[str] = None,
    auth_key: Optional[str] = None,
    priv_proto: Optional[str] = None,
    priv_key: Optional[str] = None,
):
    import pysnmp.hlapi.v3arch.asyncio as snmp

    if protocol == "snmp_v2c":
        return snmp.CommunityData(community or "public", mpModel=1)

    auth_map = {
        "NONE": snmp.usmNoAuthProtocol,
        "MD5": snmp.usmHMACMD5AuthProtocol,
        "SHA": snmp.usmHMACSHAAuthProtocol,
        "SHA256": snmp.usmHMAC192SHA256AuthProtocol,
    }
    priv_map = {
        "NONE": snmp.usmNoPrivProtocol,
        "DES": snmp.usmDESPrivProtocol,
        "AES": snmp.usmAesCfb128Protocol,
        "AES256": snmp.usmAesCfb256Protocol,
    }
    a_proto = auth_map.get((auth_proto or "NONE").upper(), snmp.usmNoAuthProtocol)
    p_proto = priv_map.get((priv_proto or "NONE").upper(), snmp.usmNoPrivProtocol)

    return snmp.UsmUserData(
        userName=username or "snmpv3",
        authKey=auth_key if a_proto != snmp.usmNoAuthProtocol else None,
        privKey=priv_key if p_proto != snmp.usmNoPrivProtocol else None,
        authProtocol=a_proto,
        privProtocol=p_proto,
    )


def _format_snmp_mac(val: Any) -> Optional[str]:
    try:
        raw_bytes = val.asOctets()
        if len(raw_bytes) == 6:
            return normalize_mac(":".join(f"{b:02X}" for b in raw_bytes))
    except Exception:
        pass
    return normalize_mac(str(val))


async def _walk_column(engine, auth_data, target, ctx, base_oid: str, max_rows: int = 96) -> dict[str, Any]:
    import pysnmp.hlapi.v3arch.asyncio as snmp

    rows: dict[str, Any] = {}
    count = 0
    async for err_ind, err_stat, _, var_binds in snmp.walk_cmd(
        engine,
        auth_data,
        target,
        ctx,
        snmp.ObjectType(snmp.ObjectIdentity(base_oid)),
        lexicographicMode=False,
    ):
        if err_ind or err_stat:
            break
        for oid_obj, val_obj in var_binds:
            oid_str = str(oid_obj)
            if not oid_str.startswith(base_oid + "."):
                return rows
            suffix = oid_str[len(base_oid) + 1 :]
            rows[suffix] = val_obj
            count += 1
            if count >= max_rows:
                return rows
    return rows


async def audit_snmp_host(
    ip_address: str,
    protocol: str = "snmp_v2c",
    community: Optional[str] = "public",
    username: Optional[str] = None,
    auth_proto: Optional[str] = None,
    auth_key: Optional[str] = None,
    priv_proto: Optional[str] = None,
    priv_key: Optional[str] = None,
    port: Optional[int] = None,
    timeout_sec: int = 5,
) -> dict[str, Any]:
    """
    SNMP v2c veya SNMP v3 (USM) ile ağ cihazları ve yazıcılardan sistem, uptime,
    Entity MIB, IF-MIB arayüzleri, Bridge-MIB MAC tablosu ve Printer-MIB toner/sayfa sayacı toplar.
    """
    import pysnmp.hlapi.v3arch.asyncio as snmp

    target_port = port or 161
    engine = snmp.SnmpEngine()
    try:
        auth_data = _build_auth_data(
            protocol=protocol,
            community=community,
            username=username,
            auth_proto=auth_proto,
            auth_key=auth_key,
            priv_proto=priv_proto,
            priv_key=priv_key,
        )
        target = await snmp.UdpTransportTarget.create(
            (ip_address, target_port),
            timeout=float(min(timeout_sec, 4)),
            retries=1,
        )
        ctx = snmp.ContextData()

        # 1. MIB-2 System Grubu
        sys_var_binds = [snmp.ObjectType(snmp.ObjectIdentity(oid)) for oid in SYS_OIDS]
        err_ind, err_stat, _, var_binds = await asyncio.wait_for(
            snmp.get_cmd(engine, auth_data, target, ctx, *sys_var_binds),
            timeout=timeout_sec + 2,
        )
        if err_ind:
            raise TimeoutError(f"SNMP yanıt vermedi ({ip_address}:{target_port}): {err_ind}")
        if err_stat:
            raise ConnectionError(f"SNMP hatası ({ip_address}): {err_stat.prettyPrint()}")

        sys_vals: dict[str, str] = {}
        uptime_seconds: Optional[int] = None
        for oid_obj, val_obj in var_binds:
            key = SYS_OIDS.get(str(oid_obj))
            if not key or isinstance(val_obj, (snmp.NoSuchObject, snmp.NoSuchInstance)):
                continue
            if key == "sysUpTime":
                try:
                    uptime_seconds = int(int(val_obj) / 100)
                except Exception:
                    pass
            else:
                sys_vals[key] = str(val_obj).strip()

        sys_descr = sys_vals.get("sysDescr", "")
        sys_name = sys_vals.get("sysName") or None

        # 2. Opsiyonel Entity MIB (Model & Seri No)
        model = None
        serial_number = None
        manufacturer = _extract_vendor_from_sysdescr(sys_descr)
        try:
            _, err_ent, _, ent_binds = await asyncio.wait_for(
                snmp.get_cmd(
                    engine,
                    auth_data,
                    target,
                    ctx,
                    snmp.ObjectType(snmp.ObjectIdentity("1.3.6.1.2.1.47.1.1.1.1.13.1")),  # entPhysicalModelName
                    snmp.ObjectType(snmp.ObjectIdentity("1.3.6.1.2.1.47.1.1.1.1.11.1")),  # entPhysicalSerialNum
                    snmp.ObjectType(snmp.ObjectIdentity("1.3.6.1.2.1.47.1.1.1.1.12.1")),  # entPhysicalMfgName
                ),
                timeout=3.0,
            )
            if not err_ent and len(ent_binds) == 3:
                for idx, attr in enumerate(("model", "serial", "mfg")):
                    val = ent_binds[idx][1]
                    if not isinstance(val, (snmp.NoSuchObject, snmp.NoSuchInstance)):
                        txt = str(val).strip()
                        if txt:
                            if attr == "model":
                                model = txt
                            elif attr == "serial":
                                serial_number = txt
                            elif attr == "mfg":
                                manufacturer = txt
        except Exception:
            pass

        # 3. IF-MIB & IP-MIB Arayüz Tabloları
        if_descr = await _walk_column(engine, auth_data, target, ctx, "1.3.6.1.2.1.2.2.1.2")
        if_speed = await _walk_column(engine, auth_data, target, ctx, "1.3.6.1.2.1.2.2.1.5")
        if_mac = await _walk_column(engine, auth_data, target, ctx, "1.3.6.1.2.1.2.2.1.6")
        if_admin = await _walk_column(engine, auth_data, target, ctx, "1.3.6.1.2.1.2.2.1.7")
        if_oper = await _walk_column(engine, auth_data, target, ctx, "1.3.6.1.2.1.2.2.1.8")

        ip_if_idx = await _walk_column(engine, auth_data, target, ctx, "1.3.6.1.2.1.4.20.1.2")
        ip_masks = await _walk_column(engine, auth_data, target, ctx, "1.3.6.1.2.1.4.20.1.3")

        idx_to_ip: dict[str, tuple[str, Optional[str]]] = {}
        for ip_suffix, idx_val in ip_if_idx.items():
            idx_key = str(idx_val)
            mask_val = str(ip_masks[ip_suffix]) if ip_suffix in ip_masks else None
            idx_to_ip[idx_key] = (ip_suffix, mask_val)

        interfaces: list[dict[str, Any]] = []
        for idx, name_val in if_descr.items():
            ip_pair = idx_to_ip.get(idx, (None, None))
            speed_raw = if_speed.get(idx)
            speed_mbps = None
            if speed_raw is not None:
                try:
                    speed_mbps = int(int(speed_raw) // 1_000_000)
                except Exception:
                    pass
            interfaces.append({
                "name": str(name_val).strip()[:128],
                "mac_address": _format_snmp_mac(if_mac.get(idx)) if idx in if_mac else None,
                "ip_address": ip_pair[0],
                "subnet_mask": ip_pair[1],
                "speed_mbps": speed_mbps,
                "admin_status": IF_STATUS_MAP.get(str(if_admin.get(idx, "")), "unknown"),
                "oper_status": IF_STATUS_MAP.get(str(if_oper.get(idx, "")), "unknown"),
            })

        # 4. Bridge-MIB MAC Öğrenme Tablosu (dot1dTpFdbAddress / dot1dTpFdbPort)
        mac_table: list[dict[str, Any]] = []
        try:
            fdb_macs = await _walk_column(engine, auth_data, target, ctx, "1.3.6.1.2.1.17.4.3.1.1", max_rows=64)
            fdb_ports = await _walk_column(engine, auth_data, target, ctx, "1.3.6.1.2.1.17.4.3.1.2", max_rows=64)
            for suffix, raw_mac in fdb_macs.items():
                mac_s = _format_snmp_mac(raw_mac)
                if mac_s:
                    mac_table.append({
                        "mac_address": mac_s,
                        "bridge_port": str(fdb_ports.get(suffix, "")),
                    })
        except Exception:
            pass

        # 5. Printer-MIB (1.3.6.1.2.1.43) Sayfa Sayacı & Toner Seviyeleri
        printer_info: dict[str, Any] = {}
        try:
            page_counts = await _walk_column(engine, auth_data, target, ctx, "1.3.6.1.2.1.43.10.2.1.4", max_rows=8)
            sup_desc = await _walk_column(engine, auth_data, target, ctx, "1.3.6.1.2.1.43.11.1.1.6", max_rows=16)
            sup_max = await _walk_column(engine, auth_data, target, ctx, "1.3.6.1.2.1.43.11.1.1.8", max_rows=16)
            sup_lvl = await _walk_column(engine, auth_data, target, ctx, "1.3.6.1.2.1.43.11.1.1.9", max_rows=16)

            total_pages = None
            for v in page_counts.values():
                try:
                    val_i = int(v)
                    if total_pages is None or val_i > total_pages:
                        total_pages = val_i
                except Exception:
                    pass

            supplies: list[dict[str, Any]] = []
            for sfx, desc_val in sup_desc.items():
                name_s = str(desc_val).strip()
                if not name_s:
                    continue
                try:
                    mx = int(sup_max.get(sfx, 100))
                    lv = int(sup_lvl.get(sfx, -1))
                    pct = round((lv / mx) * 100) if mx > 0 and lv >= 0 else None
                except Exception:
                    mx, lv, pct = None, None, None
                supplies.append({
                    "name": name_s[:100],
                    "percent": pct,
                    "level": lv,
                    "level_pct": pct,
                    "current_level": lv,
                    "max_capacity": mx,
                })

            if total_pages is not None or supplies:
                printer_info = {
                    "page_count": total_pages,
                    "page_count_total": total_pages,
                    "toners": supplies,
                    "supplies": supplies,
                }
        except Exception:
            pass

        if mac_table:
            printer_info["mac_table_count"] = len(mac_table)
            printer_info["mac_table_sample"] = mac_table[:32]

        if_num_str = sys_vals.get("ifNumber")
        if_count = int(if_num_str) if if_num_str and if_num_str.isdigit() else len(interfaces)
        if not model and if_count > 0:
            model = f"{if_count} Port Ağ Cihazı"

        return {
            "hostname": sys_name.split(".")[0] if sys_name else None,
            "fqdn": sys_name,
            "os_name": sys_descr.splitlines()[0][:120] if sys_descr else "SNMP Managed OS",
            "os_version": sys_descr.splitlines()[0][:120] if sys_descr else None,
            "manufacturer": manufacturer,
            "model": model,
            "serial_number": serial_number,
            "uptime_seconds": uptime_seconds,
            "snmp_sys_descr": sys_descr,
            "snmp_location": sys_vals.get("sysLocation"),
            "snmp_data": {
                "sysObjectID": sys_vals.get("sysObjectID"),
                "ipForwarding": sys_vals.get("ipForwarding"),
                "ifNumber": if_count,
            },
            "interfaces": interfaces,
            "mac_table": mac_table,
            "printer_info": printer_info,
            "audit_method": protocol,
        }
    finally:
        try:
            engine.close_dispatcher()
        except Exception:
            pass
