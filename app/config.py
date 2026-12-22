import sys
from functools import lru_cache
from pathlib import Path
from typing import Optional
from urllib.parse import unquote
from pydantic_settings import BaseSettings, SettingsConfigDict


def get_app_root() -> Path:
    """
    Taşınabilir uygulama kök dizinini döndürür.
    PyInstaller (.exe) ile paketlendiğinde çalıştırılabilir dosyanın bulunduğu klasördür;
    geliştirme ortamında proje kök dizinidir.
    """
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def get_resource_root() -> Path:
    """Salt-okunur gömülü kaynakların (frontend vb.) bulunduğu dizini döndürür."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)
    return get_app_root()


def get_frontend_dir() -> Path:
    """Harici özelleştirilmiş frontend varsa onu, yoksa gömülü frontend dizinini döndürür."""
    external = get_app_root() / "frontend"
    if (external / "index.html").is_file():
        return external
    return get_resource_root() / "frontend"


def is_portable_mode() -> bool:
    """Uygulamanın paketlenmiş/taşınabilir bir dağıtım içinden çalışıp çalışmadığını döndürür."""
    if getattr(sys, "frozen", False):
        return True
    app_root = get_app_root()
    return (app_root / "runtime" / "python.exe").is_file() or (app_root / ".portable").is_file()


def _is_sqlite_path_absolute(raw_path: str) -> bool:
    if not raw_path or raw_path == ":memory:":
        return True
    if raw_path.startswith("/") or raw_path.startswith("\\"):
        return True
    if len(raw_path) >= 2 and raw_path[1] == ":" and raw_path[0].isalpha():
        return True
    return False


def resolve_sqlite_url(db_url: str, app_root: Optional[Path] = None) -> str:
    """Göreli SQLite bağlantı dizesini (.env veya varsayılan) uygulama köküne sabitleyip mutlak yapar."""
    prefix = "sqlite:///"
    if not db_url.startswith(prefix):
        return db_url

    rest = db_url[len(prefix) :]
    path_part, sep, query_part = rest.partition("?")
    query_suffix = f"?{query_part}" if sep else ""
    decoded_path = unquote(path_part)

    if decoded_path == ":memory:":
        return db_url

    if _is_sqlite_path_absolute(decoded_path):
        # POSIX mutlak yolu (sqlite:////tmp/x.db) koru
        clean_local = decoded_path.lstrip("/") if decoded_path.startswith("/") and sys.platform == "win32" else decoded_path
        try:
            Path(clean_local).parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
        return db_url

    root = (app_root or get_app_root()).resolve()
    resolved = (root / decoded_path).resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    return f"{prefix}{resolved.as_posix()}{query_suffix}"


def resolve_portable_path(file_path: str, app_root: Optional[Path] = None) -> str:
    """Göreli dosya yollarını her zaman uygulama köküne göre mutlak yola çevirir."""
    candidate = Path(file_path)
    if candidate.is_absolute():
        candidate.parent.mkdir(parents=True, exist_ok=True)
        return str(candidate)
    resolved = ((app_root or get_app_root()).resolve() / candidate).resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    return str(resolved)


def get_sqlite_db_path(settings: Optional["Settings"] = None) -> Optional[Path]:
    """Aktif SQLite veritabanı dosyasının gerçek disk yolunu döndürür (PostgreSQL ise None)."""
    cfg = settings or get_settings()
    prefix = "sqlite:///"
    if not cfg.database_url.startswith(prefix):
        return None
    raw = unquote(cfg.database_url[len(prefix) :].partition("?")[0])
    if raw == ":memory:" or not raw:
        return None
    return Path(raw)


BASE_DIR = get_app_root()
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)


class Settings(BaseSettings):
    """Uygulama yapılandırma ayarları (.env veya ortam değişkenlerinden okunur)."""

    app_name: str = "NetPulse ITAM — Agentless Network & IT Asset Management"
    app_version: str = "1.0.0"
    database_url: str = f"sqlite:///{(DATA_DIR / 'itam.db').as_posix()}"
    fernet_key: str = ""
    fernet_key_file: str = str(DATA_DIR / ".fernet.key")

    # Tarama ve timeout parametreleri
    scan_max_concurrency: int = 64
    ping_timeout_sec: float = 1.2
    port_timeout_sec: float = 0.8
    audit_timeout_sec: int = 20
    max_cidr_hosts: int = 1024

    app_host: str = "0.0.0.0"
    app_port: int = 8000

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    def model_post_init(self, __context) -> None:
        app_root = get_app_root()
        self.database_url = resolve_sqlite_url(self.database_url, app_root=app_root)
        self.fernet_key_file = resolve_portable_path(self.fernet_key_file, app_root=app_root)


@lru_cache
def get_settings() -> Settings:
    return Settings()

