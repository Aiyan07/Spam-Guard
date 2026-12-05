"""Database repository for history queries, bulk deletion, CSV export, and analytics."""
from __future__ import annotations

import csv
import io
import json
import uuid
from collections import Counter, defaultdict
from datetime import datetime, time, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from backend.app.database.models import ScanHistory


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _csv_safe(value: str) -> str:
    """Neutralize CSV formula injection (=, +, -, @, tab, CR) on untrusted message text."""
    s = str(value or "")
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def _make_preview(text: str, max_len: int = 120) -> str:
    compact = " ".join((text or "").split())
    if len(compact) <= max_len:
        return compact
    return compact[: max_len - 1] + "…"


def _to_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def _row_to_dict(row: ScanHistory) -> Dict[str, Any]:
    return {
        "id": row.id,
        "message": row.message,
        "message_preview": row.message_preview,
        "prediction": row.prediction,
        "verdict": row.verdict,
        "class_id": row.class_id,
        "confidence": round(float(row.confidence), 2),
        "spam_probability": round(float(row.spam_probability), 4),
        "ham_probability": round(float(row.ham_probability), 4),
        "reasons": json.loads(row.reasons_json or "[]"),
        "categories": json.loads(row.categories_json or "[]"),
        "extracted_urls": json.loads(row.extracted_urls_json or "[]"),
        "model_version": row.model_version,
        "scan_type": row.scan_type,
        "created_at": _to_iso(row.created_at),
    }


def _parse_date_bound(date_str: Optional[str], end_of_day: bool = False) -> Optional[datetime]:
    if not date_str:
        return None
    s = date_str.strip()
    if not s:
        return None
    try:
        if len(s) == 10:
            d = datetime.strptime(s, "%Y-%m-%d").date()
            return datetime.combine(d, time.max if end_of_day else time.min, tzinfo=timezone.utc)
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _build_filters(
    q: Optional[str] = None,
    verdict: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
) -> List[Any]:
    clauses = []
    if q and q.strip():
        escaped = _escape_like(q.strip())
        pattern = f"%{escaped}%"
        clauses.append(
            ScanHistory.message.ilike(pattern, escape="\\")
            | ScanHistory.reasons_json.ilike(pattern, escape="\\")
        )
    if verdict and verdict.strip().lower() in {"spam", "ham", "uncertain"}:
        clauses.append(ScanHistory.verdict == verdict.strip().lower())
    dt_from = _parse_date_bound(date_from, end_of_day=False)
    if dt_from is not None:
        clauses.append(ScanHistory.created_at >= dt_from)
    dt_to = _parse_date_bound(date_to, end_of_day=True)
    if dt_to is not None:
        clauses.append(ScanHistory.created_at <= dt_to)
    return clauses


class ScanHistoryRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def create(
        self,
        *,
        message: str,
        prediction: str,
        verdict: str,
        class_id: int,
        confidence: float,
        spam_probability: float,
        ham_probability: float,
        reasons: List[str],
        categories: List[str],
        extracted_urls: List[str],
        model_version: str,
        scan_type: str = "single",
        created_at: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        rec = ScanHistory(
            id=str(uuid.uuid4()),
            message=message,
            message_preview=_make_preview(message),
            prediction=prediction,
            verdict=verdict,
            class_id=class_id,
            confidence=confidence,
            spam_probability=spam_probability,
            ham_probability=ham_probability,
            reasons_json=json.dumps(reasons),
            categories_json=json.dumps(categories),
            extracted_urls_json=json.dumps(extracted_urls),
            model_version=model_version,
            scan_type=scan_type,
            created_at=created_at or datetime.now(timezone.utc),
        )
        self.session.add(rec)
        self.session.commit()
        self.session.refresh(rec)
        return _row_to_dict(rec)

    def create_many(self, items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        records = []
        for item in items:
            records.append(
                ScanHistory(
                    id=item.get("id") or str(uuid.uuid4()),
                    message=item["message"],
                    message_preview=_make_preview(item["message"]),
                    prediction=item["prediction"],
                    verdict=item["verdict"],
                    class_id=item["class_id"],
                    confidence=item["confidence"],
                    spam_probability=item["spam_probability"],
                    ham_probability=item["ham_probability"],
                    reasons_json=json.dumps(item.get("reasons") or []),
                    categories_json=json.dumps(item.get("categories") or []),
                    extracted_urls_json=json.dumps(item.get("extracted_urls") or []),
                    model_version=item["model_version"],
                    scan_type=item.get("scan_type", "batch"),
                    created_at=item.get("created_at") or datetime.now(timezone.utc),
                )
            )
        self.session.add_all(records)
        self.session.commit()
        return [_row_to_dict(r) for r in records]

    def list(
        self,
        *,
        q: Optional[str] = None,
        verdict: Optional[str] = None,
        date_from: Optional[str] = None,
        date_to: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Tuple[int, List[Dict[str, Any]]]:
        clauses = _build_filters(q=q, verdict=verdict, date_from=date_from, date_to=date_to)
        count_stmt = select(func.count(ScanHistory.id))
        list_stmt = select(ScanHistory).order_by(ScanHistory.created_at.desc())
        if clauses:
            count_stmt = count_stmt.where(*clauses)
            list_stmt = list_stmt.where(*clauses)
        total = int(self.session.scalar(count_stmt) or 0)
        rows = self.session.scalars(list_stmt.limit(limit).offset(offset)).all()
        return total, [_row_to_dict(r) for r in rows]

    def get(self, scan_id: str) -> Optional[Dict[str, Any]]:
        row = self.session.get(ScanHistory, scan_id)
        return _row_to_dict(row) if row else None

    def delete_one(self, scan_id: str) -> bool:
        row = self.session.get(ScanHistory, scan_id)
        if not row:
            return False
        self.session.delete(row)
        self.session.commit()
        return True

    def bulk_delete(self, ids: List[str]) -> int:
        if not ids:
            return 0
        stmt = delete(ScanHistory).where(ScanHistory.id.in_(ids))
        res = self.session.execute(stmt)
        self.session.commit()
        return int(res.rowcount or 0)

    def clear_all(self) -> int:
        stmt = delete(ScanHistory)
        res = self.session.execute(stmt)
        self.session.commit()
        return int(res.rowcount or 0)

    def export_csv(
        self,
        *,
        q: Optional[str] = None,
        verdict: Optional[str] = None,
        date_from: Optional[str] = None,
        date_to: Optional[str] = None,
    ) -> str:
        _, rows = self.list(q=q, verdict=verdict, date_from=date_from, date_to=date_to, limit=5000, offset=0)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "id", "created_at", "verdict", "prediction", "confidence_pct",
            "spam_probability", "ham_probability", "scan_type", "model_version",
            "categories", "reasons", "extracted_urls", "message",
        ])
        for r in rows:
            writer.writerow([
                r["id"],
                r["created_at"],
                r["verdict"],
                r["prediction"],
                r["confidence"],
                r["spam_probability"],
                r["ham_probability"],
                r["scan_type"],
                r["model_version"],
                _csv_safe("; ".join(r["categories"])),
                _csv_safe("; ".join(r["reasons"])),
                _csv_safe("; ".join(r["extracted_urls"])),
                _csv_safe(r["message"]),
            ])
        return buf.getvalue()

    def analytics_summary(self) -> Dict[str, Any]:
        rows = self.session.scalars(select(ScanHistory).order_by(ScanHistory.created_at.asc())).all()
        total = len(rows)
        if total == 0:
            return {
                "total_analyzed": 0,
                "spam_count": 0,
                "ham_count": 0,
                "uncertain_count": 0,
                "spam_percentage": 0.0,
                "ham_percentage": 0.0,
                "uncertain_percentage": 0.0,
                "avg_confidence": 0.0,
                "daily_trends": [],
                "top_categories": [],
                "note": "No stored scan records yet. Scan messages to populate real analytics from the SQLite database.",
            }

        spam_cnt = sum(1 for r in rows if r.verdict == "spam")
        ham_cnt = sum(1 for r in rows if r.verdict == "ham")
        unc_cnt = sum(1 for r in rows if r.verdict == "uncertain")
        avg_conf = sum(float(r.confidence) for r in rows) / total

        daily: Dict[str, Dict[str, int]] = defaultdict(lambda: {"total": 0, "spam": 0, "ham": 0, "uncertain": 0})
        cat_counter: Counter[str] = Counter()

        for r in rows:
            dt = r.created_at
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            day_key = dt.astimezone(timezone.utc).strftime("%Y-%m-%d")
            daily[day_key]["total"] += 1
            if r.verdict in daily[day_key]:
                daily[day_key][r.verdict] += 1
            for cat in json.loads(r.categories_json or "[]"):
                cat_counter[str(cat)] += 1

        daily_trends = [
            {"date": d, **counts}
            for d, counts in sorted(daily.items())[-30:]
        ]
        top_categories = [
            {"category": cat, "count": cnt}
            for cat, cnt in cat_counter.most_common(10)
        ]

        return {
            "total_analyzed": total,
            "spam_count": spam_cnt,
            "ham_count": ham_cnt,
            "uncertain_count": unc_cnt,
            "spam_percentage": round((spam_cnt / total) * 100.0, 2),
            "ham_percentage": round((ham_cnt / total) * 100.0, 2),
            "uncertain_percentage": round((unc_cnt / total) * 100.0, 2),
            "avg_confidence": round(avg_conf, 2),
            "daily_trends": daily_trends,
            "top_categories": top_categories,
            "note": "Metrics reflect messages analyzed in this SpamGuard database only and do not represent real-world threat prevalence.",
        }
