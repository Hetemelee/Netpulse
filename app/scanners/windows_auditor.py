import asyncio
import base64
import json
import re
from typing import Any, Optional


LICENSE_STATUS_MAP = {
    0: "Unlicensed",
    1: "Licensed",
    2: "OOBGrace",
    3: "OOTGrace",
    4: "NonGenuineGrace",
    5: "Notification",
    6: "ExtendedGrace",
}

MEMORY_TYPE_MAP = {
    20: "DDR",
    21: "DDR2",
    24: "DDR3",
    26: "DDR4",
    27: "LPDDR",
    28: "LPDDR2",
    29: "LPDDR3",
    30: "LPDDR4",
    34: "DDR5",
    35: "LPDDR5",
}


WINDOWS_INVENTORY_PS = r"""
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$board = Get-CimInstance Win32_BaseBoard
$cpus = @(Get-CimInstance Win32_Processor)

# Fiziksel disk tipleri (SSD / NVMe / HDD) ve saglik durumu eslemesi
$physMap = @{}
try {
    $partDiskMap = @{}
    foreach ($p in @(Get-Partition)) {
        if ($p.DriveLetter) {
            $partDiskMap["$($p.DriveLetter):"] = $p.DiskNumber
        }
    }
    $diskBusMap = @{}
    foreach ($d in @(Get-PhysicalDisk)) {
        $mtype = [string]$d.MediaType
        if ([string]$d.BusType -eq 'NVMe') { $mtype = 'NVMe' }
        elseif ($mtype -eq 'Unspecified' -or [string]::IsNullOrWhiteSpace($mtype)) { $mtype = [string]$d.BusType }
        $diskBusMap["$($d.DeviceId)"] = @{
            media_type = if ($mtype) { $mtype } else { 'Unknown' }
            health_status = if ($d.HealthStatus) { [string]$d.HealthStatus } else { 'Healthy' }
            model = [string]$d.FriendlyName
        }
    }
    foreach ($dl in $partDiskMap.Keys) {
        $dn = "$($partDiskMap[$dl])"
        if ($diskBusMap.ContainsKey($dn)) {
            $physMap[$dl] = $diskBusMap[$dn]
        }
    }
} catch {}

$volHealthMap = @{}
try {
    foreach ($v in @(Get-Volume)) {
        if ($v.DriveLetter) {
            $volHealthMap["$($v.DriveLetter):"] = [string]$v.HealthStatus
        }
    }
} catch {}

$disks = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3") | ForEach-Object {
    $size = [int64]($_.Size)
    $free = [int64]($_.FreeSpace)
    $usedPct = if ($size -gt 0) { [math]::Round((($size - $free) / $size) * 100, 1) } else { 0 }
    $dev = $_.DeviceID
    $pInfo = $physMap[$dev]
    $health = if ($volHealthMap.ContainsKey($dev) -and $volHealthMap[$dev]) { $volHealthMap[$dev] } elseif ($pInfo) { $pInfo.health_status } else { 'Healthy' }
    [PSCustomObject]@{
        device = $dev
        label = $_.VolumeName
        filesystem = $_.FileSystem
        size_bytes = $size
        free_bytes = $free
        size_gb = [math]::Round($size / 1GB, 2)
        free_gb = [math]::Round($free / 1GB, 2)
        used_pct = $usedPct
        media_type = if ($pInfo -and $pInfo.media_type) { $pInfo.media_type } else { 'Unknown' }
        health_status = $health
    }
}

# RAM Slotlari
$ramSlots = @(Get-CimInstance Win32_PhysicalMemory) | ForEach-Object {
    [PSCustomObject]@{
        slot = if ($_.DeviceLocator) { [string]$_.DeviceLocator } else { [string]$_.BankLabel }
        bank = [string]$_.BankLabel
        capacity_bytes = [int64]$_.Capacity
        speed_mhz = if ($_.ConfiguredClockSpeed) { [int]$_.ConfiguredClockSpeed } elseif ($_.Speed) { [int]$_.Speed } else { $null }
        manufacturer = if ($_.Manufacturer) { [string]$_.Manufacturer.Trim() } else { $null }
        part_number = if ($_.PartNumber) { [string]$_.PartNumber.Trim() } else { $null }
        smbios_type = [int]($_.SMBIOSMemoryType)
    }
}

# Ekran Kartlari (GPU)
$gpus = @(Get-CimInstance Win32_VideoController) | ForEach-Object {
    [PSCustomObject]@{
        name = [string]$_.Name
        driver_version = [string]$_.DriverVersion
        vram_bytes = if ($_.AdapterRAM) { [int64]$_.AdapterRAM } else { $null }
        processor = [string]$_.VideoProcessor
        status = [string]$_.Status
    }
}

# Ag Arayuzleri
$nics = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True") | ForEach-Object {
    [PSCustomObject]@{
        name = $_.Description
        description = $_.Description
        mac_address = $_.MACAddress
        ip_address = if ($_.IPAddress) { ($_.IPAddress | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1) } else { $null }
        subnet_mask = if ($_.IPSubnet) { ($_.IPSubnet | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1) } else { $null }
        gateway = if ($_.DefaultIPGateway) { ($_.DefaultIPGateway | Select-Object -First 1) } else { $null }
        is_dhcp = [bool]$_.DHCPEnabled
        dns_servers = if ($_.DNSServerSearchOrder) { @($_.DNSServerSearchOrder) } else { @() }
        oper_status = "up"
        admin_status = "up"
    }
}

# Yerel Kullanicilar
$users = @(Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True") | ForEach-Object {
    [PSCustomObject]@{
        name = $_.Name
        disabled = [bool]$_.Disabled
        lockout = [bool]$_.Lockout
        description = $_.Description
    }
}

# Yerel Administrators Grubu Uyeleri (SID S-1-5-32-544 ile dil bagimsiz)
$localAdmins = @()
try {
    $adminSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $adminGroupName = $adminSid.Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
    if (Get-Command Get-LocalGroupMember -ErrorAction SilentlyContinue) {
        $localAdmins = @(Get-LocalGroupMember -Group $adminGroupName | ForEach-Object {
            [PSCustomObject]@{
                name = [string]$_.Name
                object_class = [string]$_.ObjectClass
                principal_source = [string]$_.PrincipalSource
            }
        })
    } else {
        $localAdmins = @(Get-CimInstance Win32_GroupUser | Where-Object {
            $_.GroupComponent -match [regex]::Escape($adminGroupName)
        } | ForEach-Object {
            $pc = [string]$_.PartComponent
            $dom = if ($pc -match 'Domain="([^"]+)"') { $Matches[1] } else { '' }
            $nm = if ($pc -match 'Name="([^"]+)"') { $Matches[1] } else { $pc }
            [PSCustomObject]@{ name = if ($dom) { "$dom\$nm" } else { $nm }; object_class = 'Account'; principal_source = 'Local/AD' }
        })
    }
} catch {}

# Aktif Oturum Acmis Kullanici
$loggedInUser = if ($cs.UserName) { [string]$cs.UserName } else { $null }
if (-not $loggedInUser) {
    try {
        $qLines = @(quser 2>$null | Select-Object -Skip 1)
        foreach ($ql in $qLines) {
            $trim = $ql.Trim()
            if ($trim -match '^>?(\S+)\s+.*?(Active|Etkin)') {
                $loggedInUser = $Matches[1]
                break
            }
        }
    } catch {}
}

# Windows OEM/BIOS Urun Anahtari & Aktivasyon Durumu
$sls = Get-CimInstance -ClassName SoftwareLicensingService | Select-Object -First 1
$oa3Key = if ($sls -and $sls.OA3xOriginalProductKey) { [string]$sls.OA3xOriginalProductKey.Trim() } else { $null }
$slp = Get-CimInstance -ClassName SoftwareLicensingProduct | Where-Object {
    $_.ApplicationID -eq '55c92734-d682-4d71-983e-d6ec3f16059f' -and $_.PartialProductKey
} | Select-Object -First 1
$licStatusCode = if ($slp) { [int]$slp.LicenseStatus } else { $null }

# Antivirus & Windows Defender Durumu
$avProducts = @()
try {
    $avList = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct)
    foreach ($av in $avList) {
        $state = [int]($av.productState)
        $enabled = (($state -band 0x1000) -ne 0)
        $updated = (($state -band 0x0010) -eq 0)
        $avProducts += [PSCustomObject]@{
            name = [string]$av.displayName
            enabled = $enabled
            up_to_date = $updated
            product_state = $state
        }
    }
} catch {}

$defenderEnabled = $null
$realtimeEnabled = $null
$sigUpToDate = $null
try {
    $mp = Get-MpComputerStatus
    if ($mp) {
        $defenderEnabled = [bool]$mp.AntivirusEnabled
        $realtimeEnabled = [bool]$mp.RealTimeProtectionEnabled
        $sigUpToDate = if ($null -ne $mp.AntivirusSignatureAge) { ([int]$mp.AntivirusSignatureAge -le 7) } else { $true }
    }
} catch {}

# Servisler
$services = @(Get-CimInstance Win32_Service | Sort-Object State, Name | Select-Object -First 120) | ForEach-Object {
    [PSCustomObject]@{
        name = $_.Name
        display_name = $_.DisplayName
        state = $_.State
        start_mode = $_.StartMode
    }
}

# 64-bit ve 32-bit (Wow6432Node) Kurulu Yazilimlar
$regPaths = @(
    @{ path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'; src = 'win_registry_x64' },
    @{ path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'; src = 'win_registry_x86' }
)
$softwareList = New-Object System.Collections.Generic.List[object]
$seen = New-Object System.Collections.Generic.HashSet[string]
foreach ($rp in $regPaths) {
    Get-ItemProperty $rp.path | Where-Object { $_.DisplayName } | ForEach-Object {
        $key = "$($_.DisplayName)|$($_.DisplayVersion)"
        if ($seen.Add($key)) {
            $softwareList.Add([PSCustomObject]@{
                name = $_.DisplayName.Trim()
                version = if ($_.DisplayVersion) { $_.DisplayVersion.ToString().Trim() } else { $null }
                publisher = if ($_.Publisher) { $_.Publisher.ToString().Trim() } else { $null }
                install_date = if ($_.InstallDate) { $_.InstallDate.ToString().Trim() } else { $null }
                size_kb = if ($_.EstimatedSize) { [int64]$_.EstimatedSize } else { $null }
                source = $rp.src
            })
        }
    }
}

$uptimeSec = $null
if ($os.LastBootUpTime) {
    $uptimeSec = [int64]((Get-Date) - $os.LastBootUpTime).TotalSeconds
}

$totalCores = ($cpus | Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum
if (-not $totalCores) { $totalCores = ($cpus | Measure-Object -Property NumberOfCores -Sum).Sum }

$payload = [PSCustomObject]@{
    hostname = $cs.Name
    fqdn = if ($cs.Domain) { "$($cs.Name).$($cs.Domain)" } else { $cs.Name }
    os_name = $os.Caption
    os_version = "$($os.Version) (Build $($os.BuildNumber))"
    os_arch = $os.OSArchitecture
    manufacturer = if ($cs.Manufacturer) { $cs.Manufacturer } else { $board.Manufacturer }
    model = if ($cs.Model) { $cs.Model } else { $board.Product }
    serial_number = $bios.SerialNumber
    bios_serial = $bios.SerialNumber
    motherboard_serial = $board.SerialNumber
    cpu_model = if ($cpus.Count -gt 0) { $cpus[0].Name.Trim() } else { $null }
    cpu_cores = [int]$totalCores
    ram_bytes = [int64]$cs.TotalPhysicalMemory
    ram_slots = @($ramSlots)
    gpu_info = @($gpus)
    uptime_seconds = $uptimeSec
    oa3x_product_key = $oa3Key
    os_license_status_code = $licStatusCode
    os_license_name = if ($slp) { [string]$slp.Name } else { $null }
    partial_product_key = if ($slp) { [string]$slp.PartialProductKey } else { $null }
    logged_in_user = $loggedInUser
    local_admins = @($localAdmins)
    antivirus = [PSCustomObject]@{
        products = @($avProducts)
        defender_enabled = $defenderEnabled
        realtime_protection = $realtimeEnabled
        signatures_up_to_date = $sigUpToDate
    }
    disks = @($disks)
    interfaces = @($nics)
    local_users = @($users)
    services = @($services)
    software = @($softwareList | Select-Object -First 500)
}

$payload | ConvertTo-Json -Depth 6 -Compress
"""


def mask_product_key(raw_key: Optional[str], partial_key: Optional[str] = None) -> Optional[str]:
    """25 karakterlik Windows ürün anahtarını yalnızca son 5 haneyi gösterecek şekilde maskeler."""
    if raw_key and len(raw_key.strip()) >= 5:
        clean = raw_key.strip().upper()
        last5 = clean.replace("-", "")[-5:]
        return f"XXXXX-XXXXX-XXXXX-XXXXX-{last5}"
    if partial_key and len(partial_key.strip()) >= 4:
        return f"XXXXX-XXXXX-XXXXX-XXXXX-{partial_key.strip().upper()[-5:]}"
    return None


def _ensure_list(val: Any) -> list[Any]:
    if val is None:
        return []
    if isinstance(val, list):
        return val
    return [val]


def parse_windows_audit_payload(raw_data: dict[str, Any], method: str = "winrm") -> dict[str, Any]:
    """
    PowerShell ConvertTo-Json veya RPC/WMI fallback çıktısını tek bir
    standart ITAM envanter sözlüğüne normalize eder.
    """
    data = dict(raw_data)

    # RAM Slotlarını normalize et
    normalized_slots: list[dict[str, Any]] = []
    for slot in _ensure_list(data.get("ram_slots")):
        if not isinstance(slot, dict):
            continue
        smbios_code = slot.get("smbios_type")
        mem_type = slot.get("memory_type") or MEMORY_TYPE_MAP.get(int(smbios_code), "RAM") if smbios_code else "RAM"
        cap = slot.get("capacity_bytes")
        normalized_slots.append({
            "slot": slot.get("slot") or slot.get("bank") or "DIMM",
            "bank": slot.get("bank"),
            "capacity_bytes": int(cap) if cap is not None else None,
            "capacity_gb": round(int(cap) / (1024 ** 3), 1) if cap else None,
            "speed_mhz": slot.get("speed_mhz"),
            "manufacturer": slot.get("manufacturer"),
            "part_number": slot.get("part_number"),
            "memory_type": mem_type,
        })

    # Ekran kartları
    normalized_gpus = [g for g in _ensure_list(data.get("gpu_info")) if isinstance(g, dict) and g.get("name")]

    # Lisans durumu & Ürün anahtarı
    oa3_raw = data.pop("oa3x_product_key", None)
    partial_key = data.pop("partial_product_key", None)
    lic_code = data.pop("os_license_status_code", None)
    lic_name = data.pop("os_license_name", None)
    lic_status = data.get("os_license_status")
    if not lic_status and lic_code is not None:
        lic_status = LICENSE_STATUS_MAP.get(int(lic_code), f"Code-{lic_code}")
    elif not lic_status and (oa3_raw or partial_key):
        lic_status = "Licensed"

    # Antivirus / Defender özetleme
    av_raw = data.pop("antivirus", None)
    if isinstance(data.get("antivirus_status"), dict):
        av_status = data["antivirus_status"]
    else:
        av_raw = av_raw if isinstance(av_raw, dict) else {}
        products = [p for p in _ensure_list(av_raw.get("products")) if isinstance(p, dict)]
        defender_en = av_raw.get("defender_enabled")
        realtime_en = av_raw.get("realtime_protection")
        sig_ok = av_raw.get("signatures_up_to_date")
        primary_av = products[0]["name"] if products else ("Windows Defender" if defender_en is not None else "Tespit Edilemedi")
        any_enabled = any(p.get("enabled") for p in products) or bool(defender_en and realtime_en)
        if any_enabled:
            overall = "Protected"
        elif products or defender_en is False:
            overall = "Disabled"
        else:
            overall = "Unknown"
        av_status = {
            "status": overall,
            "primary_av": primary_av,
            "products": products,
            "defender_enabled": defender_en,
            "realtime_protection": realtime_en,
            "signatures_up_to_date": sig_ok,
        }

    normalized = {
        "hostname": data.get("hostname"),
        "fqdn": data.get("fqdn"),
        "os_name": data.get("os_name"),
        "os_version": data.get("os_version"),
        "os_arch": data.get("os_arch"),
        "manufacturer": data.get("manufacturer"),
        "model": data.get("model"),
        "serial_number": data.get("serial_number") or data.get("bios_serial"),
        "bios_serial": data.get("bios_serial") or data.get("serial_number"),
        "motherboard_serial": data.get("motherboard_serial"),
        "cpu_model": data.get("cpu_model"),
        "cpu_cores": data.get("cpu_cores"),
        "ram_bytes": data.get("ram_bytes"),
        "ram_slots": normalized_slots,
        "gpu_info": normalized_gpus,
        "uptime_seconds": data.get("uptime_seconds"),
        "oa3x_product_key": oa3_raw,
        "windows_product_key_masked": data.get("windows_product_key_masked") or mask_product_key(oa3_raw, partial_key),
        "os_license_status": lic_status,
        "os_license_name": lic_name,
        "logged_in_user": data.get("logged_in_user"),
        "local_admins": [a for a in _ensure_list(data.get("local_admins")) if a],
        "antivirus_status": av_status,
        "disks": [d for d in _ensure_list(data.get("disks")) if isinstance(d, dict)],
        "interfaces": [i for i in _ensure_list(data.get("interfaces")) if isinstance(i, dict)],
        "local_users": [u for u in _ensure_list(data.get("local_users")) if isinstance(u, dict)],
        "services": [s for s in _ensure_list(data.get("services")) if isinstance(s, dict)],
        "software": [sw for sw in _ensure_list(data.get("software")) if isinstance(sw, dict)],
        "audit_method": method,
    }
    return normalized


def _encode_ps_command(script: str) -> str:
    return base64.b64encode(script.encode("utf-16le")).decode("ascii")


def _run_winrm_sync(
    ip_address: str,
    username: str,
    password: str,
    domain: Optional[str] = None,
    port: Optional[int] = None,
    auth_type: str = "ntlm",
    timeout_sec: int = 20,
) -> dict[str, Any]:
    """pywinrm kullanarak hedef Windows makineden derin PowerShell JSON envanteri çeker."""
    import winrm  # type: ignore
    from winrm.exceptions import AuthenticationError, WinRMOperationTimeoutError, WinRMTransportError  # type: ignore

    target_port = port or 5985
    scheme = "https" if target_port == 5986 else "http"
    endpoint = f"{scheme}://{ip_address}:{target_port}/wsman"

    full_user = f"{domain}\\{username}" if domain and "\\" not in username and "@" not in username else username
    transport = auth_type if auth_type in ("ntlm", "basic", "kerberos", "credssp") else "ntlm"

    session = winrm.Session(
        endpoint,
        auth=(full_user, password),
        transport=transport,
        server_cert_validation="ignore",
        read_timeout_sec=timeout_sec + 5,
        operation_timeout_sec=timeout_sec,
    )

    encoded = _encode_ps_command(WINDOWS_INVENTORY_PS)
    try:
        resp = session.run_cmd("powershell", ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded])
    except AuthenticationError as exc:
        raise PermissionError(f"WinRM kimlik doğrulama hatası ({full_user}): {exc}") from exc
    except WinRMOperationTimeoutError as exc:
        raise TimeoutError(f"WinRM işlem zaman aşımı ({ip_address}:{target_port}): {exc}") from exc
    except WinRMTransportError as exc:
        raise ConnectionError(f"WinRM taşıma hatası ({ip_address}:{target_port}): {exc}") from exc
    except Exception as exc:
        raise ConnectionError(f"WinRM bağlantı hatası ({ip_address}:{target_port}): {exc}") from exc

    if resp.status_code != 0:
        err_text = resp.std_err.decode("utf-8", errors="ignore").strip()
        raise RuntimeError(f"WinRM PowerShell hata kodu {resp.status_code}: {err_text[:300]}")

    raw_out = resp.std_out.decode("utf-8", errors="ignore").strip()
    if not raw_out:
        raise RuntimeError("WinRM PowerShell boş çıktı döndürdü.")

    json_start = raw_out.find("{")
    if json_start == -1:
        raise RuntimeError(f"WinRM çıktısı geçerli JSON değil: {raw_out[:200]}")

    parsed = json.loads(raw_out[json_start:])
    return parse_windows_audit_payload(parsed, method="winrm")


def _read_remote_uninstall_smb_rrp(
    ip_address: str,
    username: str,
    password: str,
    domain: str,
) -> list[dict[str, Any]]:
    """impacket Remote Registry (SMB 445 \\winreg) üzerinden kurulu yazılım listesini çeker."""
    from impacket.dcerpc.v5 import rrp, transport  # type: ignore

    rpctransport = transport.SMBTransport(
        ip_address,
        445,
        r"\winreg",
        username=username,
        password=password,
        domain=domain,
    )
    dce = rpctransport.get_dce_rpc()
    dce.connect()
    dce.bind(rrp.MSRPC_UUID_RRP)

    software: list[dict[str, Any]] = []
    seen: set[str] = set()
    try:
        hklm = rrp.hOpenLocalMachine(dce)["phKey"]
        subkeys = [
            (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "smb_winreg_x64"),
            (r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "smb_winreg_x86"),
        ]
        for sub_path, src in subkeys:
            try:
                ans = rrp.hBaseRegOpenKey(dce, hklm, sub_path, samDesired=rrp.KEY_READ)
                root_key = ans["phkResult"]
            except Exception:
                continue

            idx = 0
            while len(software) < 400:
                try:
                    enum_ans = rrp.hBaseRegEnumKey(dce, root_key, idx)
                    child_name = enum_ans["lpNameOut"].rstrip("\x00")
                    idx += 1
                except Exception:
                    break

                try:
                    c_ans = rrp.hBaseRegOpenKey(dce, root_key, child_name, samDesired=rrp.KEY_READ)
                    ck = c_ans["phkResult"]
                    vals: dict[str, Any] = {}
                    for val_name in ("DisplayName", "DisplayVersion", "Publisher", "InstallDate"):
                        try:
                            q = rrp.hBaseRegQueryValue(dce, ck, val_name)
                            vals[val_name] = str(q[1]).rstrip("\x00").strip()
                        except Exception:
                            pass
                    rrp.hBaseRegCloseKey(dce, ck)
                    disp = vals.get("DisplayName")
                    if disp:
                        uniq = f"{disp}|{vals.get('DisplayVersion', '')}"
                        if uniq not in seen:
                            seen.add(uniq)
                            software.append({
                                "name": disp,
                                "version": vals.get("DisplayVersion") or None,
                                "publisher": vals.get("Publisher") or None,
                                "install_date": vals.get("InstallDate") or None,
                                "source": src,
                            })
                except Exception:
                    continue
            rrp.hBaseRegCloseKey(dce, root_key)
    finally:
        try:
            dce.disconnect()
        except Exception:
            pass
    return software


def _run_wmi_impacket_sync(
    ip_address: str,
    username: str,
    password: str,
    domain: Optional[str] = None,
    timeout_sec: int = 18,
) -> dict[str, Any]:
    """
    WinRM başarısız olduğunda DCOM/RPC (135) & SMB Remote Registry (445)
    üzerinden yedek WMI envanteri toplar (impacket -> WMI COM yedek zinciri).
    """
    dom = domain or ""

    # 1. Platform bağımsız Impacket DCOM WMI + SMB WinReg
    try:
        from impacket.dcerpc.v5.dcom import wmi as imp_wmi  # type: ignore
        from impacket.dcerpc.v5.dcomrt import DCOMConnection  # type: ignore

        dcom = DCOMConnection(ip_address, username=username, password=password, domain=dom, oxidResolver=True)
        try:
            iInterface = dcom.CoCreateInstanceEx(imp_wmi.CLSID_WbemLevel1Login, imp_wmi.IID_IWbemLevel1Login)
            login = imp_wmi.IWbemLevel1Login(iInterface)
            services = login.NTLMLogin("//./root/cimv2", None, None)
            login.RemRelease()

            def _wql_rows(wql: str) -> list[dict[str, Any]]:
                out_rows: list[dict[str, Any]] = []
                enum = services.ExecQuery(wql)
                while True:
                    try:
                        obj = enum.Next(0xFFFFFFFF, 1)[0]
                        props = obj.getProperties()
                        out_rows.append({k: v.get("value") for k, v in props.items()})
                    except Exception:
                        break
                return out_rows

            os_rows = _wql_rows("SELECT Caption, Version, BuildNumber, OSArchitecture FROM Win32_OperatingSystem")
            cs_rows = _wql_rows("SELECT Name, Domain, Manufacturer, Model, TotalPhysicalMemory, UserName FROM Win32_ComputerSystem")
            bios_rows = _wql_rows("SELECT SerialNumber FROM Win32_BIOS")
            cpu_rows = _wql_rows("SELECT Name, NumberOfLogicalProcessors, NumberOfCores FROM Win32_Processor")
            disk_rows = _wql_rows("SELECT DeviceID, VolumeName, FileSystem, Size, FreeSpace FROM Win32_LogicalDisk WHERE DriveType=3")

            os_row = os_rows[0] if os_rows else {}
            cs_row = cs_rows[0] if cs_rows else {}
            bios_row = bios_rows[0] if bios_rows else {}

            disks = []
            for dr in disk_rows:
                size = int(dr.get("Size") or 0)
                free = int(dr.get("FreeSpace") or 0)
                used_pct = round(((size - free) / size) * 100, 1) if size > 0 else 0
                disks.append({
                    "device": dr.get("DeviceID"),
                    "label": dr.get("VolumeName"),
                    "filesystem": dr.get("FileSystem"),
                    "size_bytes": size,
                    "free_bytes": free,
                    "used_pct": used_pct,
                    "media_type": "Unknown",
                    "health_status": "Healthy",
                })

            software: list[dict[str, Any]] = []
            try:
                software = _read_remote_uninstall_smb_rrp(ip_address, username, password, dom)
            except Exception:
                pass

            payload = {
                "hostname": cs_row.get("Name"),
                "fqdn": f"{cs_row.get('Name')}.{cs_row.get('Domain')}" if cs_row.get("Domain") else cs_row.get("Name"),
                "os_name": os_row.get("Caption"),
                "os_version": f"{os_row.get('Version', '')} (Build {os_row.get('BuildNumber', '')})".strip(),
                "os_arch": os_row.get("OSArchitecture"),
                "manufacturer": cs_row.get("Manufacturer"),
                "model": cs_row.get("Model"),
                "serial_number": bios_row.get("SerialNumber"),
                "bios_serial": bios_row.get("SerialNumber"),
                "cpu_model": (cpu_rows[0].get("Name") or "").strip() if cpu_rows else None,
                "cpu_cores": sum(int(c.get("NumberOfLogicalProcessors") or c.get("NumberOfCores") or 0) for c in cpu_rows) or None,
                "ram_bytes": int(cs_row["TotalPhysicalMemory"]) if cs_row.get("TotalPhysicalMemory") else None,
                "logged_in_user": cs_row.get("UserName"),
                "disks": disks,
                "software": software,
            }
            return parse_windows_audit_payload(payload, method="wmi_rpc")
        finally:
            try:
                dcom.disconnect()
            except Exception:
                pass
    except Exception as imp_exc:
        low = str(imp_exc).lower()
        if any(tok in low for tok in ("logon_failure", "access_denied", "status_logon_failure", "0x80070005")):
            raise PermissionError(f"WMI/RPC kimlik doğrulama hatası ({ip_address}): {imp_exc}") from imp_exc
        if "timed out" in low or "timeout" in low:
            raise TimeoutError(f"WMI/RPC zaman aşımı ({ip_address}): {imp_exc}") from imp_exc

        # 2. Yalnızca Windows yöneticisinde yerleşik COM WMI yedeği
        try:
            import pythoncom  # type: ignore
            import wmi  # type: ignore

            pythoncom.CoInitialize()
            try:
                user_arg = f"{domain}\\{username}" if domain and "\\" not in username else username
                conn = wmi.WMI(computer=ip_address, user=user_arg, password=password)
                os_row = conn.Win32_OperatingSystem()[0]
                cs_row = conn.Win32_ComputerSystem()[0]
                bios_row = conn.Win32_BIOS()[0]
                cpus = conn.Win32_Processor()
                disks = []
                for d in conn.Win32_LogicalDisk(DriveType=3):
                    sz = int(d.Size or 0)
                    fr = int(d.FreeSpace or 0)
                    disks.append({
                        "device": d.DeviceID,
                        "label": d.VolumeName,
                        "filesystem": d.FileSystem,
                        "size_bytes": sz,
                        "free_bytes": fr,
                        "used_pct": round(((sz - fr) / sz) * 100, 1) if sz > 0 else 0,
                        "media_type": "Unknown",
                        "health_status": "Healthy",
                    })
                return parse_windows_audit_payload({
                    "hostname": cs_row.Name,
                    "fqdn": f"{cs_row.Name}.{cs_row.Domain}" if cs_row.Domain else cs_row.Name,
                    "os_name": os_row.Caption,
                    "os_version": f"{os_row.Version} (Build {os_row.BuildNumber})",
                    "os_arch": os_row.OSArchitecture,
                    "manufacturer": cs_row.Manufacturer,
                    "model": cs_row.Model,
                    "serial_number": bios_row.SerialNumber,
                    "bios_serial": bios_row.SerialNumber,
                    "cpu_model": cpus[0].Name.strip() if cpus else None,
                    "cpu_cores": sum(int(c.NumberOfLogicalProcessors or c.NumberOfCores or 0) for c in cpus) or None,
                    "ram_bytes": int(cs_row.TotalPhysicalMemory) if cs_row.TotalPhysicalMemory else None,
                    "logged_in_user": cs_row.UserName,
                    "disks": disks,
                }, method="wmi_com")
            finally:
                pythoncom.CoUninitialize()
        except Exception as com_exc:
            raise ConnectionError(f"Windows WMI/RPC/SMB bağlantısı başarısız ({ip_address}): {imp_exc} | {com_exc}") from com_exc


async def audit_windows_host(
    ip_address: str,
    username: str,
    password: str,
    domain: Optional[str] = None,
    port: Optional[int] = None,
    auth_type: str = "ntlm",
    timeout_sec: int = 20,
) -> dict[str, Any]:
    """WinRM envanter toplama işlemini thread havuzunda asenkron yürütür."""
    return await asyncio.wait_for(
        asyncio.to_thread(
            _run_winrm_sync,
            ip_address,
            username,
            password,
            domain,
            port,
            auth_type,
            timeout_sec,
        ),
        timeout=timeout_sec + 10,
    )


async def audit_windows_rpc_fallback(
    ip_address: str,
    username: str,
    password: str,
    domain: Optional[str] = None,
    timeout_sec: int = 18,
) -> dict[str, Any]:
    """WinRM erişilemediğinde WMI/RPC (135) & SMB WinReg (445) yedek toplamasını yürütür."""
    return await asyncio.wait_for(
        asyncio.to_thread(
            _run_wmi_impacket_sync,
            ip_address,
            username,
            password,
            domain,
            timeout_sec,
        ),
        timeout=timeout_sec + 8,
    )
