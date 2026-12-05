"""Single and batch message prediction endpoints."""
from __future__ import annotations

import logging
import uuid
from typing import List

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.app.api import get_app_settings, get_db, get_model_bundle
from backend.app.core.config import Settings
from backend.app.core.logging import message_fingerprint
from backend.app.database.repository import ScanHistoryRepository
from backend.app.ml.model_loader import ModelBundle
from backend.app.ml.predictor import predict_message
from backend.app.schemas.prediction import (
    BatchItemResult,
    BatchPredictRequest,
    BatchPredictResponse,
    BatchSummary,
    PredictRequest,
    PredictionResult,
)

router = APIRouter(tags=["prediction"])
logger = logging.getLogger("spamguard.predict")


@router.post("/predict", response_model=PredictionResult)
def predict_single(
    payload: PredictRequest,
    db: Session = Depends(get_db),
    bundle: ModelBundle = Depends(get_model_bundle),
) -> PredictionResult:
    result = predict_message(payload.text, bundle, scan_type="single")

    if payload.save_history:
        repo = ScanHistoryRepository(db)
        saved = repo.create(
            message=payload.text,
            prediction=result["normalized_label"],
            verdict=result["verdict"],
            class_id=result["class_id"],
            confidence=result["confidence"],
            spam_probability=result["spam_probability"],
            ham_probability=result["ham_probability"],
            reasons=result["reasons"],
            categories=result["categories"],
            extracted_urls=result["extracted_urls"],
            model_version=result["model_version"],
            scan_type="single",
        )
        result["id"] = saved["id"]

    logger.info(
        "Single message predicted",
        extra={
            "extra_fields": {
                "msg_hash": message_fingerprint(payload.text),
                "msg_len": len(payload.text),
                "verdict": result["verdict"],
                "confidence": result["confidence"],
            }
        },
    )
    return PredictionResult(**result)


@router.post("/predict/batch", response_model=BatchPredictResponse)
def predict_batch(
    payload: BatchPredictRequest,
    db: Session = Depends(get_db),
    bundle: ModelBundle = Depends(get_model_bundle),
    settings: Settings = Depends(get_app_settings),
) -> BatchPredictResponse:
    if len(payload.messages) > settings.max_batch_size:
        from fastapi import HTTPException
        raise HTTPException(
            status_code=400,
            detail=f"Batch size {len(payload.messages)} exceeds limit of {settings.max_batch_size} messages.",
        )

    items: List[BatchItemResult] = []
    to_persist = []
    spam_count = 0
    ham_count = 0
    uncertain_count = 0
    succeeded = 0
    failed = 0

    for idx, raw in enumerate(payload.messages):
        text = (raw or "").strip() if isinstance(raw, str) else ""
        preview = " ".join(text.split())[:100]
        if not text:
            failed += 1
            items.append(BatchItemResult(
                index=idx,
                status="error",
                message_preview="(empty message)",
                error="Message cannot be empty.",
            ))
            continue
        if len(text) > settings.max_message_length:
            failed += 1
            items.append(BatchItemResult(
                index=idx,
                status="error",
                message_preview=preview + "…",
                error=f"Message exceeds {settings.max_message_length} character limit.",
            ))
            continue

        res = predict_message(text, bundle, scan_type="batch")
        pred_id = str(uuid.uuid4())
        res["id"] = pred_id
        succeeded += 1
        if res["verdict"] == "spam":
            spam_count += 1
        elif res["verdict"] == "ham":
            ham_count += 1
        else:
            uncertain_count += 1

        if payload.save_history:
            to_persist.append({
                "id": pred_id,
                "message": text,
                "prediction": res["normalized_label"],
                "verdict": res["verdict"],
                "class_id": res["class_id"],
                "confidence": res["confidence"],
                "spam_probability": res["spam_probability"],
                "ham_probability": res["ham_probability"],
                "reasons": res["reasons"],
                "categories": res["categories"],
                "extracted_urls": res["extracted_urls"],
                "model_version": res["model_version"],
                "scan_type": "batch",
            })

        items.append(BatchItemResult(
            index=idx,
            status="ok",
            message_preview=preview,
            result=PredictionResult(**res),
        ))

    if payload.save_history and to_persist:
        ScanHistoryRepository(db).create_many(to_persist)

    logger.info(
        "Batch messages predicted",
        extra={
            "extra_fields": {
                "total": len(payload.messages),
                "succeeded": succeeded,
                "failed": failed,
                "spam": spam_count,
                "ham": ham_count,
                "uncertain": uncertain_count,
            }
        },
    )
    return BatchPredictResponse(
        summary=BatchSummary(
            total=len(payload.messages),
            succeeded=succeeded,
            failed=failed,
            spam_count=spam_count,
            ham_count=ham_count,
            uncertain_count=uncertain_count,
        ),
        items=items,
    )
