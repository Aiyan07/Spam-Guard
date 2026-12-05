"""Database-backed history endpoints (list, detail, delete, bulk delete, CSV export)."""
from __future__ import annotations

from typing import Optional, Union
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, Response
from sqlalchemy.orm import Session

from backend.app.api import get_db
from backend.app.core.config import ROOT_DIR
from backend.app.database.repository import ScanHistoryRepository
from backend.app.schemas.history import (
    BulkDeleteRequest,
    DeleteResponse,
    HistoryListResponse,
    HistoryRecord,
)

router = APIRouter(prefix="/history", tags=["history"])
HISTORY_HTML_PATH = ROOT_DIR / "frontend" / "pages" / "history.html"


@router.get("", response_model=None)
def list_history(
    request: Request,
    q: Optional[str] = Query(default=None, max_length=200),
    verdict: Optional[str] = Query(default=None, pattern="^(all|spam|ham|uncertain)$"),
    date_from: Optional[str] = Query(default=None, max_length=32),
    date_to: Optional[str] = Query(default=None, max_length=32),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> Union[HistoryListResponse, FileResponse]:
    accept = (request.headers.get("accept") or "").lower()
    if "text/html" in accept and "application/json" not in accept:
        if HISTORY_HTML_PATH.exists():
            return FileResponse(path=str(HISTORY_HTML_PATH), media_type="text/html; charset=utf-8")
    repo = ScanHistoryRepository(db)
    v_filter = None if (not verdict or verdict == "all") else verdict
    total, items = repo.list(
        q=q,
        verdict=v_filter,
        date_from=date_from,
        date_to=date_to,
        limit=limit,
        offset=offset,
    )
    return HistoryListResponse(
        total=total,
        limit=limit,
        offset=offset,
        items=[HistoryRecord(**item) for item in items],
    )


@router.get("/export")
def export_history_csv(
    q: Optional[str] = Query(default=None, max_length=200),
    verdict: Optional[str] = Query(default=None, pattern="^(all|spam|ham|uncertain)$"),
    date_from: Optional[str] = Query(default=None, max_length=32),
    date_to: Optional[str] = Query(default=None, max_length=32),
    db: Session = Depends(get_db),
) -> Response:
    repo = ScanHistoryRepository(db)
    v_filter = None if (not verdict or verdict == "all") else verdict
    csv_data = repo.export_csv(q=q, verdict=v_filter, date_from=date_from, date_to=date_to)
    return Response(
        content=csv_data,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="spamguard-history.csv"'},
    )


@router.post("/bulk-delete", response_model=DeleteResponse)
def bulk_delete_history(
    payload: BulkDeleteRequest,
    db: Session = Depends(get_db),
) -> DeleteResponse:
    repo = ScanHistoryRepository(db)
    deleted = repo.bulk_delete(payload.ids)
    return DeleteResponse(deleted_count=deleted)


@router.get("/{scan_id}", response_model=HistoryRecord)
def get_history_record(
    scan_id: str,
    db: Session = Depends(get_db),
) -> HistoryRecord:
    rec = ScanHistoryRepository(db).get(scan_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    return HistoryRecord(**rec)


@router.delete("/{scan_id}", response_model=DeleteResponse)
def delete_history_record(
    scan_id: str,
    db: Session = Depends(get_db),
) -> DeleteResponse:
    deleted = ScanHistoryRepository(db).delete_one(scan_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    return DeleteResponse(deleted_count=1)


@router.delete("", response_model=DeleteResponse)
def clear_history(db: Session = Depends(get_db)) -> DeleteResponse:
    deleted = ScanHistoryRepository(db).clear_all()
    return DeleteResponse(deleted_count=deleted)
