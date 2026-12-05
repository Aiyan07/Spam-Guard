"""Schemas for Link Inspector URL analysis."""
from __future__ import annotations

from typing import List, Literal
from pydantic import BaseModel, Field, field_validator


class LinkInspectRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048)

    @field_validator("url")
    @classmethod
    def clean_url(cls, v: str) -> str:
        s = v.strip()
        if not s:
            raise ValueError("URL cannot be empty.")
        if any(ch.isspace() for ch in s):
            raise ValueError("URL must not contain whitespace.")
        return s


class URLSignal(BaseModel):
    id: str
    label: str
    severity: Literal["high", "medium", "low", "info"]
    detail: str


class ReputationCheck(BaseModel):
    provider: str
    configured: bool
    status: Literal["unavailable", "unconfigured", "phishing", "clean", "not_found", "error"]
    message: str


class LinkInspectResponse(BaseModel):
    input_url: str
    normalized_url: str
    scheme: str
    domain: str
    tld: str
    path: str
    is_https: bool
    is_ip_based: bool
    is_shortened: bool
    has_punycode: bool
    has_userinfo: bool
    risk_level: Literal["high", "medium", "low"]
    risk_score: int = Field(..., ge=0, le=100)
    signals: List[URLSignal]
    reputation: ReputationCheck
    warnings: List[str]
    disclaimer: str
