"""Schemas for database-backed scan history."""
from __future__ import annotations

from typing import List, Literal
from pydantic import BaseModel, Field


class HistoryRecord(BaseModel):
    id: str
    message: str
    message_preview: str
    prediction: Literal["Spam", "Not Spam", "Uncertain"]
    verdict: Literal["spam", "ham", "uncertain"]
    class_id: Literal[0, 1, -1]
    confidence: float
    spam_probability: float
    ham_probability: float
    reasons: List[str]
    categories: List[str]
    extracted_urls: List[str]
    model_version: str
    scan_type: str
    created_at: str


class HistoryListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: List[HistoryRecord]


class BulkDeleteRequest(BaseModel):
    ids: List[str] = Field(..., min_length=1, max_length=200)


class DeleteResponse(BaseModel):
    deleted_count: int
    status: str = "ok"
