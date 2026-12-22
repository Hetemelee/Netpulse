import sys
from contextlib import asynccontextmanager
from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api import (
    ad_sync_router,
    assets_router,
    changes_router,
    credentials_router,
    dashboard_router,
    sam_router,
    scans_router,
)
from app.config import get_app_root, get_frontend_dir, get_settings, get_sqlite_db_path, is_portable_mode
from app.database import SessionLocal, get_db, init_db
from app.models.asset import Asset, InstalledSoftware
from app.models.sam import AssetSoftware
from app.scanners.discovery import get_local_ipv4_subnets
from app.schemas.asset import SystemInfoOut
from app.services.crypto import get_crypto_service
from app.services.inventory_service import reclassify_network_devices
from app.services.sam_service import get_sam_service


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    get_crypto_service()
    db = SessionLocal()
    try:
        has_raw_sw = db.query(func.count(InstalledSoftware.id)).scalar() or 0
        has_links = db.query(func.count(AssetSoftware.id)).scalar() or 0
        if has_raw_sw > 0 and has_links == 0:
            get_sam_service().backfill_missing_links(db)
        # Mevcut veritabanındaki ağ cihazlarını yeni kurallarla yeniden sınıflandır
        reclassify_network_devices(db)
    finally:
        db.close()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    frontend_dir = get_frontend_dir()
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="Lansweeper benzeri ajan-bağımsız ağ keşfi, WinRM/SSH/SNMP envanter toplama ve ITAM API.",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(dashboard_router)
    app.include_router(assets_router)
    app.include_router(credentials_router)
    app.include_router(scans_router)
    app.include_router(ad_sync_router)
    app.include_router(changes_router)
    app.include_router(sam_router)

    @app.get("/api/health", tags=["System"])
    def health_check():
        return {"status": "ok", "service": settings.app_name, "version": settings.app_version}

    @app.get("/api/system/info", response_model=SystemInfoOut, tags=["System"])
    def system_info(db: Session = Depends(get_db)):
        db_file = get_sqlite_db_path(settings)
        db_size = db_file.stat().st_size if db_file and db_file.exists() else 0
        asset_count = db.query(func.count(Asset.id)).scalar() or 0
        return SystemInfoOut(
            app_name=settings.app_name,
            app_version=settings.app_version,
            app_root=str(get_app_root()),
            db_path=str(db_file) if db_file else "PostgreSQL / Remote DB",
            db_size_bytes=db_size,
            is_portable_frozen=is_portable_mode(),
            asset_count=asset_count,
            local_subnets=get_local_ipv4_subnets(),
        )

    if frontend_dir.exists():
        app.mount("/static", StaticFiles(directory=str(frontend_dir)), name="static")

        @app.get("/", include_in_schema=False)
        def serve_spa():
            return FileResponse(str(frontend_dir / "index.html"))

    return app


app = create_app()

