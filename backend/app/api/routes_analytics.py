"""Analytics endpoint computed solely from SQLite scan records."""
from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.app.api import get_db
from backend.app.database.repository import ScanHistoryRepository
from backend.app.schemas.analytics import AnalyticsSummaryResponse

router = APIRouter(prefix="/analytics", tags=["analytics"])


@router.get("/summary", response_model=AnalyticsSummaryResponse)
def analytics_summary(db: Session = Depends(get_db)) -> AnalyticsSummaryResponse:
    data = ScanHistoryRepository(db).analytics_summary()
    return AnalyticsSummaryResponse(**data)
