import asyncio
import io
import json
import socket
from typing import Any, Optional


LINUX_INVENTORY_SH = r"""
OS_UNAME=$(uname -s 2>/dev/null)
if [ "$OS_UNAME" = "Darwin" ]; then
  echo "===MACOS==="
  hostname
  uname -m
  sw_vers -productName 2>/dev/null
  sw_vers -productVersion 2>/dev/null
  system_profiler SPHardwareDataType 2>/dev/null | head -n 30
  df -k 2>/dev/null | tail -n +2
  echo "===PKG_MAC==="
  ls -1 /Applications 2>/dev/null | head -n 150
  exit 0
fi

python3 - <<'PY' 2>/dev/null || sh -c '
echo "===META==="
hostname -f 2>/dev/null || hostname
uname -m
cat /proc/uptime 2>/dev/null | awk "{print \$1}"
cat /sys/class/dmi/id/sys_vendor 2>/dev/null || dmidecode -s system-manufacturer 2>/dev/null || echo ""
cat /sys/class/dmi/id/product_name 2>/dev/null || dmidecode -s system-product-name 2>/dev/null || echo ""
cat /sys/class/dmi/id/product_serial 2>/dev/null || dmidecode -s system-serial-number 2>/dev/null || echo ""
cat /sys/class/dmi/id/board_serial 2>/dev/null || dmidecode -s baseboard-serial-number 2>/dev/null || echo ""
echo "===OS==="
cat /etc/os-release 2>/dev/null
echo "===CPU==="
lscpu 2>/dev/null | grep -E "Model name|CPU\(s\):" || true
grep -m1 "model name" /proc/cpuinfo 2>/dev/null | cut -d: -f2
nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null
echo "===MEM==="
free -m 2>/dev/null | awk "/^Mem:/{print \$2}"
grep -m1 "MemTotal" /proc/meminfo 2>/dev/null | awk "{print \$2}"
echo "===DISK==="
df -PT -B1 2>/dev/null | tail -n +2 || df -k 2>/dev/null | tail -n +2
echo "===USERS==="
who 2>/dev/null | awk "{print \$1}" | head -n 1
awk -F: "\$3==0 || \$3>=1000 {print \$1\":\"\$3}" /etc/passwd 2>/dev/null
echo "===PKG==="
if command -v dpkg-query >/dev/null 2>&1; then
  dpkg-query -W -f="${Package}\t${Version}\t${Maintainer}\t${Installed-Size}\n" 2>/dev/null | head -n 450
elif command -v rpm >/dev/null 2>&1; then
  rpm -qa --qf "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\t%{SIZE}\n" 2>/dev/null | head -n 450
fi
'
import grp, json, os, platform, shutil, socket, subprocess

def read_first(p):
    try:
        with open(p, "r", errors="ignore") as f:
            return f.read().strip()
    except Exception:
        return None

os_info = {}
if os.path.exists("/etc/os-release"):
    with open("/etc/os-release", "r", errors="ignore") as f:
        for line in f:
            if "=" in line:
                k, v = line.strip().split("=", 1)
                os_info[k] = v.strip("\"")

cpu_model, cpu_cores = None, os.cpu_count()
if shutil.which("lscpu"):
    try:
        out = subprocess.check_output(["lscpu"], text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            if line.lower().startswith("model name:") and not cpu_model:
                cpu_model = line.split(":", 1)[1].strip()
    except Exception:
        pass
if not cpu_model and os.path.exists("/proc/cpuinfo"):
    with open("/proc/cpuinfo", "r", errors="ignore") as f:
        for line in f:
            if "model name" in line and not cpu_model:
                cpu_model = line.split(":", 1)[1].strip()

ram_bytes = None
if os.path.exists("/proc/meminfo"):
    with open("/proc/meminfo", "r", errors="ignore") as f:
        for line in f:
            if line.startswith("MemTotal:"):
                ram_bytes = int(line.split()[1]) * 1024
                break

uptime_sec = None
up = read_first("/proc/uptime")
if up:
    uptime_sec = int(float(up.split()[0]))

disks = []
try:
    out = subprocess.check_output(["df", "-PT", "-B1"], text=True, stderr=subprocess.DEVNULL)
    for row in out.splitlines()[1:]:
        cols = row.split()
        if len(cols) >= 7 and cols[1] not in ("tmpfs", "devtmpfs", "squashfs", "overlay"):
            size = int(cols[2])
            used = int(cols[3])
            avail = int(cols[4])
            pct = round((used / size) * 100, 1) if size > 0 else 0
            dev_src = cols[0].lower()
            mtype = "NVMe" if "nvme" in dev_src else ("SSD" if "ssd" in dev_src else "Disk")
            disks.append({"device": cols[6], "label": cols[0], "filesystem": cols[1], "size_bytes": size, "free_bytes": avail, "used_pct": pct, "media_type": mtype, "health_status": "Healthy"})
except Exception:
    pass

interfaces = []
try:
    raw = subprocess.check_output(["ip", "-j", "addr"], text=True, stderr=subprocess.DEVNULL)
    for iface in json.loads(raw):
        name = iface.get("ifname")
        if name == "lo":
            continue
        mac = iface.get("address")
        oper = (iface.get("operstate") or "").lower()
        ip4 = None
        for addr in iface.get("addr_info", []):
            if addr.get("family") == "inet":
                ip4 = addr.get("local")
                break
        interfaces.append({"name": name, "mac_address": mac, "ip_address": ip4, "oper_status": oper, "admin_status": "up" if "UP" in iface.get("flags", []) else "down"})
except Exception:
    pass

users = []
try:
    with open("/etc/passwd", "r", errors="ignore") as f:
        for line in f:
            p = line.strip().split(":")
            if len(p) >= 3 and (p[2] == "0" or int(p[2]) >= 1000) and p[0] != "nobody":
                users.append({"name": p[0], "disabled": "nologin" in p[-1] or "false" in p[-1], "description": f"UID {p[2]}"})
except Exception:
    pass

logged_user = None
try:
    w_out = subprocess.check_output(["who"], text=True, stderr=subprocess.DEVNULL).strip().splitlines()
    if w_out:
        logged_user = w_out[0].split()[0]
except Exception:
    pass

local_admins = [{"name": "root", "object_class": "User", "principal_source": "Local"}]
for gname in ("sudo", "wheel", "admin"):
    try:
        for member in grp.getgrnam(gname).gr_mem:
            local_admins.append({"name": member, "object_class": "User", "principal_source": gname})
    except KeyError:
        pass

gpu_info = []
if shutil.which("lspci"):
    try:
        out = subprocess.check_output(["lspci"], text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            if "VGA compatible controller" in line or "3D controller" in line:
                gpu_info.append({"name": line.split(":", 2)[-1].strip(), "status": "OK"})
    except Exception:
        pass

services = []
if shutil.which("systemctl"):
    try:
        out = subprocess.check_output(["systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--no-pager"], text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines()[:80]:
            parts = line.split(None, 4)
            if len(parts) >= 4:
                services.append({"name": parts[0], "display_name": parts[4] if len(parts) > 4 else parts[0], "state": "Running", "start_mode": "systemd"})
    except Exception:
        pass

software = []
if shutil.which("dpkg-query"):
    try:
        out = subprocess.check_output(["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Maintainer}\t${Installed-Size}\n"], text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines()[:450]:
            cols = line.split("\t")
            software.append({"name": cols[0], "version": cols[1] if len(cols)>1 else None, "publisher": cols[2] if len(cols)>2 else None, "size_kb": int(cols[3]) if len(cols)>3 and cols[3].isdigit() else None, "source": "dpkg"})
    except Exception:
        pass
elif shutil.which("rpm"):
    try:
        out = subprocess.check_output(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\t%{SIZE}\n"], text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines()[:450]:
            cols = line.split("\t")
            software.append({"name": cols[0], "version": cols[1] if len(cols)>1 else None, "publisher": cols[2] if len(cols)>2 else None, "size_kb": int(cols[3])//1024 if len(cols)>3 and cols[3].isdigit() else None, "source": "rpm"})
    except Exception:
        pass

print("JSON_PAYLOAD:" + json.dumps({
    "hostname": socket.gethostname(),
    "fqdn": socket.getfqdn(),
    "os_name": os_info.get("PRETTY_NAME") or os_info.get("NAME") or "Linux",
    "os_version": os_info.get("VERSION_ID") or platform.release(),
    "os_arch": platform.machine(),
    "manufacturer": read_first("/sys/class/dmi/id/sys_vendor"),
    "model": read_first("/sys/class/dmi/id/product_name"),
    "serial_number": read_first("/sys/class/dmi/id/product_serial"),
    "bios_serial": read_first("/sys/class/dmi/id/bios_version") or read_first("/sys/class/dmi/id/product_serial"),
    "motherboard_serial": read_first("/sys/class/dmi/id/board_serial"),
    "cpu_model": cpu_model,
    "cpu_cores": cpu_cores,
    "ram_bytes": ram_bytes,
    "gpu_info": gpu_info,
    "logged_in_user": logged_user,
    "local_admins": local_admins,
    "uptime_seconds": uptime_sec,
    "disks": disks,
    "interfaces": interfaces,
    "local_users": users,
    "services": services,
    "software": software,
}))
PY
"""


def _load_pkey(key_pem: str, passphrase: Optional[str] = None):
    import paramiko  # type: ignore

    for key_cls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
        try:
            return key_cls.from_private_key(io.StringIO(key_pem), password=passphrase or None)
        except Exception:
            continue
    raise ValueError("SSH özel anahtarı geçerli bir Ed25519, RSA veya ECDSA formatında değil.")


def _parse_macos_output(raw: str) -> dict[str, Any]:
    parts = raw.split("===PKG_MAC===")
    head_lines = [l.strip() for l in parts[0].replace("===MACOS===", "").strip().splitlines() if l.strip()]
    hostname = head_lines[0] if len(head_lines) > 0 else None
    arch = head_lines[1] if len(head_lines) > 1 else None
    prod = head_lines[2] if len(head_lines) > 2 else "macOS"
    ver = head_lines[3] if len(head_lines) > 3 else None

    model = None
    serial = None
    cpu = None
    ram_bytes = None
    for line in head_lines:
        if "Model Name:" in line:
            model = line.split(":", 1)[1].strip()
        elif "Serial Number" in line:
            serial = line.split(":", 1)[1].strip()
        elif "Processor Name:" in line or "Chip:" in line:
            cpu = line.split(":", 1)[1].strip()
        elif "Memory:" in line and "GB" in line:
            try:
                gb = float(line.split(":", 1)[1].replace("GB", "").strip())
                ram_bytes = int(gb * (1024 ** 3))
            except Exception:
                pass

    software = []
    if len(parts) > 1:
        for app_name in parts[1].splitlines():
            clean = app_name.strip()
            if clean.endswith(".app"):
                software.append({"name": clean[:-4], "source": "macos_app"})

    return {
        "hostname": hostname.split(".")[0] if hostname else None,
        "fqdn": hostname,
        "os_name": prod,
        "os_version": ver,
        "os_arch": arch,
        "manufacturer": "Apple Inc.",
        "model": model,
        "serial_number": serial,
        "cpu_model": cpu,
        "ram_bytes": ram_bytes,
        "software": software,
        "audit_method": "ssh",
    }


def _run_ssh_sync(
    ip_address: str,
    username: str,
    password: Optional[str] = None,
    ssh_private_key: Optional[str] = None,
    ssh_passphrase: Optional[str] = None,
    port: Optional[int] = None,
    timeout_sec: int = 20,
) -> dict[str, Any]:
    import paramiko  # type: ignore

    target_port = port or 22
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    pkey = _load_pkey(ssh_private_key, ssh_passphrase) if ssh_private_key else None

    try:
        client.connect(
            hostname=ip_address,
            port=target_port,
            username=username,
            password=password if not pkey else None,
            pkey=pkey,
            timeout=timeout_sec,
            banner_timeout=timeout_sec,
            auth_timeout=timeout_sec,
            look_for_keys=False,
            allow_agent=False,
        )
        _, stdout, stderr = client.exec_command(LINUX_INVENTORY_SH, timeout=timeout_sec)
        out = stdout.read().decode("utf-8", errors="ignore")
        err = stderr.read().decode("utf-8", errors="ignore")
    except paramiko.AuthenticationException as exc:
        raise PermissionError(f"SSH kimlik doğrulama hatası ({username}@{ip_address}): {exc}") from exc
    except (socket.timeout, TimeoutError) as exc:
        raise TimeoutError(f"SSH zaman aşımı ({ip_address}:{target_port}): {exc}") from exc
    except paramiko.SSHException as exc:
        raise ConnectionError(f"SSH protokol hatası ({ip_address}:{target_port}): {exc}") from exc
    except Exception as exc:
        raise ConnectionError(f"SSH bağlantı hatası ({ip_address}:{target_port}): {exc}") from exc
    finally:
        client.close()

    if "===MACOS===" in out:
        return _parse_macos_output(out)

    marker = "JSON_PAYLOAD:"
    if marker in out:
        payload_str = out.split(marker, 1)[1].strip().splitlines()[0]
        data = json.loads(payload_str)
        data["audit_method"] = "ssh"
        return data

    if "===META===" in out:
        return _parse_posix_fallback(out)

    raise RuntimeError(f"SSH envanter çıktısı ayrıştırılamadı: {(err or out)[:250]}")


def _parse_posix_fallback(raw: str) -> dict[str, Any]:
    sections: dict[str, str] = {}
    current = None
    buf: list[str] = []
    for line in raw.splitlines():
        if line.startswith("===") and line.endswith("==="):
            if current:
                sections[current] = "\n".join(buf).strip()
            current = line.strip("=")
            buf = []
        else:
            buf.append(line)
    if current:
        sections[current] = "\n".join(buf).strip()

    meta_lines = sections.get("META", "").splitlines()
    fqdn = meta_lines[0].strip() if len(meta_lines) > 0 else None
    arch = meta_lines[1].strip() if len(meta_lines) > 1 else None
    uptime_s = int(float(meta_lines[2])) if len(meta_lines) > 2 and meta_lines[2] else None
    vendor = meta_lines[3].strip() or None if len(meta_lines) > 3 else None
    model = meta_lines[4].strip() or None if len(meta_lines) > 4 else None
    serial = meta_lines[5].strip() or None if len(meta_lines) > 5 else None
    board_serial = meta_lines[6].strip() or None if len(meta_lines) > 6 else None

    os_name = "Linux"
    os_ver = None
    for line in sections.get("OS", "").splitlines():
        if line.startswith("PRETTY_NAME="):
            os_name = line.split("=", 1)[1].strip('"')
        elif line.startswith("VERSION_ID="):
            os_ver = line.split("=", 1)[1].strip('"')

    cpu_model = None
    cpu_cores = None
    for line in sections.get("CPU", "").splitlines():
        s = line.strip()
        if not s:
            continue
        if "model name" in s.lower() and ":" in s and not cpu_model:
            cpu_model = s.split(":", 1)[1].strip()
        elif "cpu(s):" in s.lower() and ":" in s:
            try:
                cpu_cores = int(s.split(":", 1)[1].strip())
            except ValueError:
                pass
        elif s.isdigit() and not cpu_cores:
            cpu_cores = int(s)
        elif not cpu_model and ":" not in s:
            cpu_model = s

    mem_lines = [m.strip() for m in sections.get("MEM", "").splitlines() if m.strip()]
    ram_bytes = None
    if mem_lines:
        if mem_lines[0].isdigit():
            ram_bytes = int(mem_lines[0]) * 1024 * 1024
        elif len(mem_lines) > 1 and mem_lines[1].isdigit():
            ram_bytes = int(mem_lines[1]) * 1024

    disks: list[dict[str, Any]] = []
    for row in sections.get("DISK", "").splitlines():
        cols = row.split()
        if len(cols) >= 7 and cols[1] not in ("tmpfs", "devtmpfs", "squashfs", "overlay") and cols[2].isdigit():
            size = int(cols[2])
            avail = int(cols[4])
            used = int(cols[3])
            disks.append({
                "device": cols[6],
                "label": cols[0],
                "filesystem": cols[1],
                "size_bytes": size,
                "free_bytes": avail,
                "used_pct": round((used / size) * 100, 1) if size > 0 else 0,
            })

    users_lines = sections.get("USERS", "").splitlines()
    logged_in_user = users_lines[0].strip() if users_lines and ":" not in users_lines[0] else None

    software = []
    for line in sections.get("PKG", "").splitlines():
        cols = line.split("\t")
        if cols[0]:
            software.append({
                "name": cols[0],
                "version": cols[1] if len(cols) > 1 else None,
                "publisher": cols[2] if len(cols) > 2 else None,
                "size_kb": int(cols[3]) if len(cols) > 3 and cols[3].isdigit() else None,
                "source": "pkg",
            })

    return {
        "hostname": fqdn.split(".")[0] if fqdn else None,
        "fqdn": fqdn,
        "os_name": os_name,
        "os_version": os_ver,
        "os_arch": arch,
        "manufacturer": vendor,
        "model": model,
        "serial_number": serial,
        "bios_serial": serial,
        "motherboard_serial": board_serial,
        "cpu_model": cpu_model,
        "cpu_cores": cpu_cores,
        "ram_bytes": ram_bytes,
        "logged_in_user": logged_in_user,
        "uptime_seconds": uptime_s,
        "disks": disks,
        "interfaces": [],
        "local_users": [],
        "services": [],
        "software": software,
        "audit_method": "ssh",
    }


async def audit_linux_host(
    ip_address: str,
    username: str,
    password: Optional[str] = None,
    ssh_private_key: Optional[str] = None,
    ssh_passphrase: Optional[str] = None,
    port: Optional[int] = None,
    timeout_sec: int = 20,
) -> dict[str, Any]:
    """Linux / macOS SSH envanter toplama işlemini thread havuzunda asenkron yürütür."""
    return await asyncio.wait_for(
        asyncio.to_thread(
            _run_ssh_sync,
            ip_address,
            username,
            password,
            ssh_private_key,
            ssh_passphrase,
            port,
            timeout_sec,
        ),
        timeout=timeout_sec + 10,
    )
