"""FastAPI route handlers."""
from __future__ import annotations

from typing import Generator
from fastapi import Request
from sqlalchemy.orm import Session

from backend.app.core.config import Settings, get_settings
from backend.app.database.db import get_db_manager
from backend.app.ml.model_loader import ModelBundle


def get_app_settings() -> Settings:
    return get_settings()


def get_db() -> Generator[Session, None, None]:
    db = get_db_manager().get_session()
    try:
        yield db
    finally:
        db.close()


def get_model_bundle(request: Request) -> ModelBundle:
    bundle = getattr(request.app.state, "model_bundle", None)
    if bundle is None:
        from fastapi import HTTPException
        raise HTTPException(status_code=503, detail="ML model bundle is not loaded.")
    return bundle
