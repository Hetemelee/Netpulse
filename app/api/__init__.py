from app.api.ad_sync import router as ad_sync_router
from app.api.assets import router as assets_router
from app.api.changes import router as changes_router
from app.api.credentials import router as credentials_router
from app.api.dashboard import router as dashboard_router
from app.api.sam import router as sam_router
from app.api.scans import router as scans_router

__all__ = [
    "ad_sync_router",
    "assets_router",
    "changes_router",
    "credentials_router",
    "dashboard_router",
    "sam_router",
    "scans_router",
]
