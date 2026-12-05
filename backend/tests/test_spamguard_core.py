"""Unit tests for preprocessing, ML model, rule engine, SQLite repository, and security."""
from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from backend.app.core.config import Settings
from backend.app.core.security import SlidingWindowRateLimiter, safe_resolve_under
from backend.app.database.db import DatabaseManager
from backend.app.database.repository import ScanHistoryRepository
from backend.app.ml.model_loader import load_model_bundle
from backend.app.ml.predictor import predict_message
from backend.app.ml.preprocessing import normalize_for_model
from backend.app.ml.rules import analyze_rules
from backend.app.services.link_inspector import inspect_url


@pytest.fixture(scope="module")
def bundle():
    s = Settings()
    return load_model_bundle(s.model_path, s.model_metadata_path)


def test_preprocessing_unifies_masked_and_raw_entities():
    raw = "Call 9876543210 or visit https://usps-redeliver.top/track for Rs 500"
    masked = "Call <PHONE_NUMBER> or visit <URL> usps-redeliver.top for <NUMBER>"
    p1 = normalize_for_model(raw)
    p2 = normalize_for_model(masked)
    assert "tok_phone" in p1 and "tok_phone" in p2
    assert "tok_url" in p1 and "tok_url" in p2
    assert "usp" in p1 and "usp" in p2
    assert "redeliv" in p1 and "redeliv" in p2
    assert "not" in normalize_for_model("Do not share this code")


def test_rule_engine_avoids_benign_substring_false_positives():
    r_benign = analyze_rules("Hey let us meet at the bank between 2 and 4 pm, wonderful weather today!")
    assert r_benign["rule_score"] == 0.0
    assert r_benign["indicators"] == []

    r_otp_legit = analyze_rules("Your HDFC Bank OTP for transaction of Rs 1,250 is 492817. Do not share it with anyone.")
    assert r_otp_legit["rule_score"] == 0.0
    assert len(r_otp_legit["benign_signals"]) >= 1

    r_malformed = analyze_rules("Check http://[bad-ipv6-url now")
    assert r_malformed["rule_score"] > 0.0


@pytest.mark.parametrize("text", [
    "EXCLUSIVE DEAL! Get 80% off luxury watches today only. Shop now at www.deals-luxury.top before stock ends!",
    "URGENT! Your bank account is blocked. Verify OTP 847291 immediately to avoid suspension. Click http://bit.ly/bank-kyc",
    "Dear customer your UPI ID will be suspended in 2 hours. Approve Rs 1 collect request at http://192.168.1.5/upi to keep active.",
    "HDFC Alert: Your PAN KYC has expired and netbanking is restricted. Update immediately at http://hdfc-kyc-update.xyz",
    "Warning: Unauthorized login detected on your SBI account. Confirm password & PIN at https://sbi-verify-portal.top now.",
    "USPS: Your package cannot be delivered due to unpaid $2.99 shipping fee. Reschedule at https://usps-redeliver.top",
    "Part time job! Earn Rs 5000 daily liking YouTube videos from home. WhatsApp 9876543210 now to start.",
    "Congratulations! Your mobile number won 1 crore jackpot from 1XBET. Claim and withdraw reward now at http://bit.ly/win-prize",
])
def test_scam_and_spam_categories_detected(bundle, text):
    res = predict_message(text, bundle)
    assert res["verdict"] == "spam"
    assert res["class_id"] == 1
    assert res["normalized_label"] == "Spam"
    assert len(res["reasons"]) >= 1


@pytest.mark.parametrize("text", [
    "Hey, are we still meeting at the bank between 2 and 4 pm? Wonderful weather today!",
    "Your HDFC Bank OTP for transaction of Rs 1,250 is 492817. Do not share it with anyone. Valid for 5 minutes.",
    "Here are the lecture slides for tomorrow's NLP seminar: https://university.edu/slides/week5.pdf",
    "Wait... what?!?! You got tickets for Friday?! Awesome!! See you at 7pm!!!",
])
def test_legitimate_categories_not_flagged_spam(bundle, text):
    res = predict_message(text, bundle)
    assert res["verdict"] == "ham"
    assert res["class_id"] == 0
    assert res["normalized_label"] == "Not Spam"


def test_ambiguous_and_transaction_alerts(bundle):
    res_txn = predict_message(
        "Rs.500.00 debited from A/C XX1234 on 05-Dec-26 via UPI Ref 612345678901. Not you? Call 1800123456.",
        bundle,
    )
    assert res_txn["verdict"] in {"ham", "uncertain"}

    res_amb = predict_message("Please check the link and call me when free.", bundle)
    assert res_amb["verdict"] in {"ham", "uncertain", "spam"}
    assert 0.0 <= res_amb["spam_probability"] <= 1.0
    assert abs((res_amb["spam_probability"] + res_amb["ham_probability"]) - 1.0) < 1e-3


def test_link_inspector_static_checks_and_safety():
    s = Settings(phishtank_enabled=False, phishtank_api_key=None)
    ip_res = inspect_url("http://192.168.1.5/hdfc-kyc/login", s)
    assert ip_res["risk_level"] == "high"
    assert ip_res["is_ip_based"] is True
    assert ip_res["reputation"]["status"] == "unconfigured"

    short_res = inspect_url("https://bit.ly/bank-kyc", s)
    assert short_res["is_shortened"] is True
    assert short_res["risk_level"] in {"medium", "high"}

    safe_res = inspect_url("https://www.python.org/downloads/", s)
    assert safe_res["risk_level"] == "low"
    assert safe_res["is_https"] is True

    for bad in ("javascript:alert(1)", "data:text/html,hi", "http://bad url with spaces"):
        with pytest.raises(ValueError):
            inspect_url(bad, s)


def test_sqlite_repository_crud_search_csv_and_analytics():
    with tempfile.TemporaryDirectory() as td:
        mgr = DatabaseManager(Path(td) / "unit.db")
        mgr.create_tables()
        try:
            with mgr.get_session() as db:
                repo = ScanHistoryRepository(db)
                empty_ana = repo.analytics_summary()
                assert empty_ana["total_analyzed"] == 0

                r1 = repo.create(
                    message="=CMD('calc') Verify OTP 100%_test",
                    prediction="Spam",
                    verdict="spam",
                    class_id=1,
                    confidence=94.5,
                    spam_probability=0.945,
                    ham_probability=0.055,
                    reasons=["Requests OTP"],
                    categories=["financial"],
                    extracted_urls=[],
                    model_version="spamguard-sms-v3.0.0",
                    scan_type="single",
                )
                r2 = repo.create(
                    message="Meet me at 5pm",
                    prediction="Not Spam",
                    verdict="ham",
                    class_id=0,
                    confidence=91.0,
                    spam_probability=0.09,
                    ham_probability=0.91,
                    reasons=["No indicators"],
                    categories=[],
                    extracted_urls=[],
                    model_version="spamguard-sms-v3.0.0",
                    scan_type="single",
                )

                total, items = repo.list(q="100%_test")
                assert total == 1 and items[0]["id"] == r1["id"]

                # Wildcard character % should not match everything when escaped
                total_pct, _ = repo.list(q="100%")
                assert total_pct == 1

                csv_out = repo.export_csv()
                assert "'=CMD('calc')" in csv_out

                ana = repo.analytics_summary()
                assert ana["total_analyzed"] == 2
                assert ana["spam_count"] == 1
                assert ana["ham_count"] == 1

                assert repo.delete_one(r1["id"]) is True
                assert repo.get(r1["id"]) is None
                assert repo.bulk_delete([r2["id"]]) == 1
                assert repo.list()[0] == 0
        finally:
            mgr.engine.dispose()


def test_security_helpers():
    base = Path.cwd()
    ok = safe_resolve_under(base, "frontend/pages/index.html")
    assert ok.name == "index.html"
    with pytest.raises(ValueError):
        safe_resolve_under(base, "../../Windows/System32/drivers/etc/hosts")

    limiter = SlidingWindowRateLimiter(max_requests=3, window_seconds=60)
    assert limiter.allow("127.0.0.1") is True
    assert limiter.allow("127.0.0.1") is True
    assert limiter.allow("127.0.0.1") is True
    assert limiter.allow("127.0.0.1") is False
