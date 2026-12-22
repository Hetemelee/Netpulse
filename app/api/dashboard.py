from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.asset import DashboardStatsOut
from app.services.inventory_service import get_dashboard_stats

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/stats", response_model=DashboardStatsOut)
def read_dashboard_stats(db: Session = Depends(get_db)):
    """Ana panel KPI özetlerini, OS/cihaz dağılımını ve son uyarıları döner."""
    return get_dashboard_stats(db)

