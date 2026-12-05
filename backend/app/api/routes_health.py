"""Health check endpoint."""
from __future__ import annotations

from typing import Any, Dict
from fastapi import APIRouter, Depends, Request
from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.api import get_app_settings, get_db
from backend.app.core.config import Settings

router = APIRouter(tags=["health"])


@router.get("/health")
def health(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Dict[str, Any]:
    bundle = getattr(request.app.state, "model_bundle", None)
    db_ok = False
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False

    model_ok = bundle is not None
    status = "ok" if (db_ok and model_ok) else "degraded"
    return {
        "status": status,
        "app": settings.app_name,
        "version": settings.app_version,
        "model_loaded": model_ok,
        "model_version": bundle.model_version if bundle else None,
        "database_ok": db_ok,
    }
