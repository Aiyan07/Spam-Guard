"""Schemas for single and batch message prediction."""
from __future__ import annotations

from typing import List, Literal, Optional
from pydantic import BaseModel, Field, field_validator


class IndicatorOut(BaseModel):
    id: str
    category: str
    label: str
    severity: str
    evidence: str = ""


class PredictRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=2000, description="Message text to analyze")
    save_history: bool = Field(default=True, description="Whether to persist scan in SQLite history")

    @field_validator("text")
    @classmethod
    def strip_and_check_non_empty(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Message text cannot be empty or whitespace only.")
        return cleaned


class PredictionResult(BaseModel):
    id: Optional[str] = None
    verdict: Literal["spam", "ham", "uncertain"]
    normalized_label: Literal["Spam", "Not Spam", "Uncertain"]
    class_id: Literal[0, 1, -1]
    confidence: float = Field(..., ge=0.0, le=100.0)
    spam_probability: float = Field(..., ge=0.0, le=1.0)
    ham_probability: float = Field(..., ge=0.0, le=1.0)
    ml_probability: float = Field(..., ge=0.0, le=1.0)
    rule_score: float = Field(..., ge=0.0, le=1.0)
    model_version: str
    scan_type: Literal["single", "batch"] = "single"
    reasons: List[str] = Field(default_factory=list)
    categories: List[str] = Field(default_factory=list)
    indicators: List[IndicatorOut] = Field(default_factory=list)
    benign_signals: List[IndicatorOut] = Field(default_factory=list)
    extracted_urls: List[str] = Field(default_factory=list)
    scan_summary: str
    disclaimer: str
    created_at: str


class BatchPredictRequest(BaseModel):
    messages: List[str] = Field(..., min_length=1, max_length=100)
    save_history: bool = Field(default=True, description="Whether valid batch items are recorded in history")


class BatchItemResult(BaseModel):
    index: int
    status: Literal["ok", "error"]
    message_preview: str
    error: Optional[str] = None
    result: Optional[PredictionResult] = None


class BatchSummary(BaseModel):
    total: int
    succeeded: int
    failed: int
    spam_count: int
    ham_count: int
    uncertain_count: int


class BatchPredictResponse(BaseModel):
    summary: BatchSummary
    items: List[BatchItemResult]
