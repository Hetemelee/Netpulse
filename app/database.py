from typing import Generator
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings


class Base(DeclarativeBase):
    """Tüm ORM modellerinin temel sınıfı."""
    pass


def _build_engine():
    settings = get_settings()
    db_url = settings.database_url
    is_sqlite = db_url.startswith("sqlite")

    connect_args = {"check_same_thread": False, "timeout": 30} if is_sqlite else {}
    engine = create_engine(
        db_url,
        connect_args=connect_args,
        pool_pre_ping=True,
        future=True,
    )

    if is_sqlite:
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.execute("PRAGMA busy_timeout=5000;")
            cursor.close()

    return engine


engine = _build_engine()
SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False, class_=Session)


def get_db() -> Generator[Session, None, None]:
    """FastAPI Dependency Injection için veritabanı oturumu üreticisi."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _ensure_column_migrations() -> None:
    """Mevcut SQLite/PostgreSQL veritabanlarını veri kaybetmeden yeni kurumsal sütunlarla günceller."""
    inspector = inspect(engine)
    if "assets" not in inspector.get_table_names():
        return

    existing_cols = {col["name"] for col in inspector.get_columns("assets")}
    is_sqlite = engine.url.drivername.startswith("sqlite")
    json_sql = "JSON" if is_sqlite else "JSONB"

    pending_asset_columns: dict[str, str] = {
        "bios_serial": "VARCHAR(128)",
        "motherboard_serial": "VARCHAR(128)",
        "ram_slots": f"{json_sql} NOT NULL DEFAULT '[]'",
        "gpu_info": f"{json_sql} NOT NULL DEFAULT '[]'",
        "windows_product_key_encrypted": "TEXT",
        "windows_product_key_masked": "VARCHAR(64)",
        "os_license_status": "VARCHAR(64)",
        "logged_in_user": "VARCHAR(255)",
        "local_admins": f"{json_sql} NOT NULL DEFAULT '[]'",
        "antivirus_status": f"{json_sql} NOT NULL DEFAULT '{{}}'",
        "printer_info": f"{json_sql} NOT NULL DEFAULT '{{}}'",
        "ad_domain_id": "INTEGER REFERENCES ad_domain_configs(id) ON DELETE SET NULL",
        "ad_ou_id": "INTEGER REFERENCES ad_organizational_units(id) ON DELETE SET NULL",
        "ad_distinguished_name": "VARCHAR(512)",
        "ad_last_logon": "TIMESTAMP",
        "last_snapshot_at": "TIMESTAMP",
        "is_locked": "BOOLEAN NOT NULL DEFAULT 0",
    }

    with engine.begin() as conn:
        for col_name, col_ddl in pending_asset_columns.items():
            if col_name not in existing_cols:
                conn.execute(text(f"ALTER TABLE assets ADD COLUMN {col_name} {col_ddl}"))


def init_db() -> None:
    """Tüm veritabanı tablolarını oluşturur ve eksik şema sütunlarını güvenle tamamlar."""
    import app.models  # noqa: F401
    Base.metadata.create_all(bind=engine)
    _ensure_column_migrations()
