"""Model and dataset transparency endpoints."""
from __future__ import annotations

from typing import Any, Dict
from fastapi import APIRouter, Depends

from backend.app.api import get_app_settings, get_model_bundle
from backend.app.core.config import Settings
from backend.app.ml.model_loader import ModelBundle
from backend.app.services.dataset_service import get_datasets_info_payload, get_model_info_payload

router = APIRouter(tags=["transparency"])


@router.get("/model/info")
def model_info(
    bundle: ModelBundle = Depends(get_model_bundle),
    settings: Settings = Depends(get_app_settings),
) -> Dict[str, Any]:
    return get_model_info_payload(bundle, settings)


@router.get("/datasets/info")
def datasets_info(settings: Settings = Depends(get_app_settings)) -> Dict[str, Any]:
    return get_datasets_info_payload(settings)
