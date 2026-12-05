"""Link Inspector endpoint for safe structural URL inspection."""
from __future__ import annotations

import logging
from fastapi import APIRouter, Depends, HTTPException

from backend.app.api import get_app_settings
from backend.app.core.config import Settings
from backend.app.core.logging import message_fingerprint
from backend.app.schemas.link_inspector import LinkInspectRequest, LinkInspectResponse
from backend.app.services.link_inspector import inspect_url

router = APIRouter(prefix="/links", tags=["link-inspector"])
logger = logging.getLogger("spamguard.links")


@router.post("/inspect", response_model=LinkInspectResponse)
def inspect_link(
    payload: LinkInspectRequest,
    settings: Settings = Depends(get_app_settings),
) -> LinkInspectResponse:
    try:
        result = inspect_url(payload.url, settings)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    logger.info(
        "Link inspected",
        extra={
            "extra_fields": {
                "url_hash": message_fingerprint(result["normalized_url"]),
                "risk_level": result["risk_level"],
                "reputation_status": result["reputation"]["status"],
            }
        },
    )
    return LinkInspectResponse(**result)
