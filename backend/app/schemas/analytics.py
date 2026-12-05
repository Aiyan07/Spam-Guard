"""Schemas for analytics derived strictly from stored SQLite records."""
from __future__ import annotations

from typing import List
from pydantic import BaseModel


class DailyTrendPoint(BaseModel):
    date: str
    total: int
    spam: int
    ham: int
    uncertain: int


class CategoryCount(BaseModel):
    category: str
    count: int


class AnalyticsSummaryResponse(BaseModel):
    total_analyzed: int
    spam_count: int
    ham_count: int
    uncertain_count: int
    spam_percentage: float
    ham_percentage: float
    uncertain_percentage: float
    avg_confidence: float
    daily_trends: List[DailyTrendPoint]
    top_categories: List[CategoryCount]
    note: str
