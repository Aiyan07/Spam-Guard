"""End-to-end FastAPI integration tests using ASGI transport."""
from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

import httpx

from backend.app.core.config import Settings
from backend.app.database.db import get_db_manager
from backend.app.main import create_app


async def _run_integration_suite() -> None:
    with tempfile.TemporaryDirectory() as td:
        settings = Settings(database_path=Path(td) / "integration.db")
        app = create_app(settings)
        try:
            async with app.router.lifespan_context(app):
                transport = httpx.ASGITransport(app=app)
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
                    # 1. Health
                    h = await client.get("/health")
                    assert h.status_code == 200
                    hj = h.json()
                    assert hj["status"] == "ok" and hj["model_loaded"] is True and hj["database_ok"] is True

                    # 2. All 9 pages & security headers & CSP (no inline scripts)
                    pages = ["/", "/detect", "/batch-scan", "/history", "/analytics", "/link-inspector", "/model-data", "/how-it-works", "/about"]
                    for route in pages:
                        r = await client.get(route, headers={"Accept": "text/html,application/xhtml+xml"})
                        assert r.status_code == 200, f"Route {route} failed"
                        assert "text/html" in r.headers.get("content-type", ""), f"{route} returned {r.headers.get('content-type')}"
                        assert "content-security-policy" in r.headers
                        assert "<script>" not in r.text

                    # Assets check
                    for asset in ("/assets/css/tokens.css", "/assets/css/layout.css", "/assets/css/components.css", "/assets/js/api.js", "/assets/js/ui.js"):
                        ar = await client.get(asset)
                        assert ar.status_code == 200, f"Asset {asset} failed"

                    # 3. Single predict: valid spam, valid ham, invalid empty, invalid oversized
                    p_spam = await client.post("/predict", json={"text": "URGENT! Your bank account is blocked. Verify OTP 847291 at http://bit.ly/bank-kyc"})
                    assert p_spam.status_code == 200
                    psj = p_spam.json()
                    assert psj["verdict"] == "spam" and psj["id"]

                    p_ham = await client.post("/predict", json={"text": "Hey bro are we meeting at the library at 4pm?"})
                    assert p_ham.status_code == 200
                    assert p_ham.json()["verdict"] == "ham"

                    p_empty = await client.post("/predict", json={"text": "   "})
                    assert p_empty.status_code == 422

                    p_big = await client.post("/predict", json={"text": "x" * 2500})
                    assert p_big.status_code == 422

                    # 4. Batch predict with one invalid item — should NOT break valid items
                    b_res = await client.post("/predict/batch", json={"messages": [
                        "Win 1 crore from 1XBET withdraw now!",
                        "   ",
                        "See you after class tomorrow.",
                    ]})
                    assert b_res.status_code == 200
                    bj = b_res.json()
                    assert bj["summary"]["total"] == 3
                    assert bj["summary"]["succeeded"] == 2
                    assert bj["summary"]["failed"] == 1
                    assert bj["items"][1]["status"] == "error"

                    # 5. History search, filter, detail, CSV export, delete, bulk delete, clear
                    hl = await client.get("/history?verdict=spam", headers={"Accept": "application/json"})
                    assert hl.status_code == 200
                    assert hl.json()["total"] >= 2

                    hl_default = await client.get("/history")
                    assert hl_default.status_code == 200 and "application/json" in hl_default.headers.get("content-type", "")

                    detail = await client.get(f"/history/{psj['id']}")
                    assert detail.status_code == 200

                    exp = await client.get("/history/export")
                    assert exp.status_code == 200
                    assert "text/csv" in exp.headers.get("content-type", "")

                    ana = await client.get("/analytics/summary")
                    assert ana.status_code == 200
                    assert ana.json()["total_analyzed"] == 4

                    del_one = await client.delete(f"/history/{psj['id']}")
                    assert del_one.status_code == 200

                    del_all = await client.delete("/history")
                    assert del_all.status_code == 200
                    assert (await client.get("/analytics/summary")).json()["total_analyzed"] == 0

                    # 6. Model & Datasets info
                    mi = await client.get("/model/info")
                    assert mi.status_code == 200 and mi.json()["model_version"]
                    di = await client.get("/datasets/info")
                    assert di.status_code == 200 and len(di.json()["manifest"]["datasets"]) >= 5

                    # 7. Link Inspector
                    li = await client.post("/links/inspect", json={"url": "http://192.168.1.5/upi"})
                    assert li.status_code == 200 and li.json()["risk_level"] == "high"
                    li_bad = await client.post("/links/inspect", json={"url": "javascript:alert(1)"})
                    assert li_bad.status_code == 400
        finally:
            get_db_manager().engine.dispose()


def test_full_api_integration():
    asyncio.run(_run_integration_suite())
