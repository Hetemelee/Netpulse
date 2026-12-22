"""
NetPulse ITAM Taşınabilir (Portable) Dual-Stack Başlatıcısı.
- Bulunduğu klasörü çalışma kökü yapar (klasör veya .exe taşınsa bile veritabanını korur).
- IPv4 (0.0.0.0) + IPv6 ([::]) soketlerini bağlayarak Windows localhost gecikmesini önler.
- Port zaten NetPulse ITAM tarafından kullanılıyorsa doğrudan tarayıcıyı açar; başka bir program
  kullanıyorsa otomatik boş port bularak sunucuyu başlatır ve web arayüzünü otomatik açar.
"""
import argparse
import json
import multiprocessing
import os
import platform
import socket
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path
from typing import Optional

import uvicorn

from app.config import get_app_root, get_settings, get_sqlite_db_path


def _ensure_stdio_for_windowless(log_dir: Path) -> None:
    """pythonw.exe gibi penceresiz başlatmalarda None olan stdout/stderr'i log dosyasına bağlar."""
    if sys.stdout is None or sys.stderr is None:
        log_dir.mkdir(parents=True, exist_ok=True)
        log_file = open(log_dir / "netpulse.log", "a", encoding="utf-8", buffering=1)
        if sys.stdout is None:
            sys.stdout = log_file
        if sys.stderr is None:
            sys.stderr = log_file


def _configure_console(title: str) -> None:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    if platform.system().lower() == "windows":
        try:
            import ctypes
            ctypes.windll.kernel32.SetConsoleTitleW(title)
        except Exception:
            pass


def _probe_existing_netpulse(port: int) -> bool:
    """Belirtilen portta zaten çalışan bir NetPulse ITAM örneği olup olmadığını test eder."""
    for host in ("127.0.0.1", "::1"):
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(0.3)
        try:
            sock.connect((host, port))
        except OSError:
            sock.close()
            continue
        sock.close()

        url_host = "[::1]" if ":" in host else "127.0.0.1"
        try:
            with urllib.request.urlopen(f"http://{url_host}:{port}/api/health", timeout=1.0) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                    if data.get("status") == "ok" and "NetPulse" in str(data.get("service", "")):
                        return True
        except Exception:
            return False
    return False


def _configure_socket_reuse(sock: socket.socket) -> None:
    if sys.platform == "win32":
        exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        if exclusive is not None:
            try:
                sock.setsockopt(socket.SOL_SOCKET, exclusive, 1)
            except OSError:
                pass
    else:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)


def _create_dual_stack_sockets(port: int) -> list[socket.socket]:
    sockets: list[socket.socket] = []
    try:
        sock4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        _configure_socket_reuse(sock4)
        sock4.bind(("0.0.0.0", port))
        sock4.listen(128)
        sock4.setblocking(False)
        sockets.append(sock4)

        if socket.has_ipv6:
            try:
                sock6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                _configure_socket_reuse(sock6)
                sock6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                sock6.bind(("::", port))
                sock6.listen(128)
                sock6.setblocking(False)
                sockets.append(sock6)
            except OSError as exc:
                # Port kullanımda ise (WinError 10048 / EADDRINUSE) bir sonraki porta geç
                if getattr(exc, "winerror", None) == 10048 or exc.errno in (98, 48, 10048):
                    raise
        return sockets
    except Exception:
        for s in sockets:
            try:
                s.close()
            except OSError:
                pass
        raise


def _bind_available_port(preferred_port: int) -> tuple[int, list[socket.socket]]:
    for candidate in range(preferred_port, preferred_port + 50):
        try:
            return candidate, _create_dual_stack_sockets(candidate)
        except OSError:
            continue
    # Son çare: işletim sisteminden dinamik boş port al
    sock4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock4.bind(("127.0.0.1", 0))
    sock4.listen(128)
    sock4.setblocking(False)
    return sock4.getsockname()[1], [sock4]


def _open_browser_when_ready(port: int) -> None:
    target_url = f"http://localhost:{port}"
    health_url = f"http://127.0.0.1:{port}/api/health"
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(health_url, timeout=0.5) as resp:
                if resp.status == 200:
                    webbrowser.open(target_url, new=2)
                    return
        except Exception:
            time.sleep(0.15)


def main(argv: Optional[list[str]] = None) -> int:
    multiprocessing.freeze_support()
    app_root = get_app_root()
    os.chdir(app_root)
    _ensure_stdio_for_windowless(app_root / "data")

    _configure_console("NetPulse ITAM - Tasinabilir Ag & Varlik Yonetimi")

    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--no-browser", action="store_true")
    args, _ = parser.parse_known_args(argv)

    # Ayarlar ve çalışma dizini sabitlendikten sonra FastAPI uygulamasını yükle
    settings = get_settings()
    desired_port = args.port or settings.app_port
    no_browser = args.no_browser or os.environ.get("NETPULSE_NO_BROWSER", "").strip() in ("1", "true", "yes")

    if _probe_existing_netpulse(desired_port):
        url = f"http://localhost:{desired_port}"
        print(f"[BİLGİ] NetPulse ITAM zaten çalışıyor -> {url}", flush=True)
        if not no_browser:
            webbrowser.open(url, new=2)
            print("Tarayıcı açıldı. Çıkmak için bekleyin...", flush=True)
            time.sleep(1.5)
        return 0

    port, sockets = _bind_available_port(desired_port)
    from app.main import app as fastapi_app

    db_file = get_sqlite_db_path(settings)
    db_display = str(db_file) if db_file else settings.database_url

    print("=" * 64, flush=True)
    print("  NetPulse ITAM — Taşınabilir Ağ Keşfi ve Varlık Yönetimi", flush=True)
    print("=" * 64, flush=True)
    print(f"  Web Arayüzü : http://localhost:{port}", flush=True)
    print(f"  Kök Klasör  : {app_root}", flush=True)
    print(f"  Veritabanı  : {db_display}", flush=True)
    print("  Kapatmak    : Ctrl+C yapın veya bu pencereyi kapatın.", flush=True)
    print("=" * 64, flush=True)

    if not no_browser:
        threading.Thread(target=_open_browser_when_ready, args=(port,), daemon=True).start()

    config = uvicorn.Config(
        fastapi_app,
        host=settings.app_host,
        port=port,
        log_level="info",
    )
    server = uvicorn.Server(config)
    try:
        server.run(sockets=sockets)
    except KeyboardInterrupt:
        pass
    finally:
        for s in sockets:
            try:
                s.close()
            except OSError:
                pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
