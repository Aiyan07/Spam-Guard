"""Calibrated hybrid SMS prediction service."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List

from backend.app.ml.model_loader import ModelBundle
from backend.app.ml.rules import analyze_rules

DISCLAIMER = (
    "Automated ML and rule-based assessment only — high-confidence Not Spam results "
    "are not a security guarantee. Never share OTPs, passwords, PINs, or financial credentials."
)


def compute_hybrid_probability(ml_prob: float, rule_info: Dict[str, Any], w_rule: float) -> float:
    if w_rule <= 0.0:
        return ml_prob

    r_score = float(rule_info["rule_score"])
    benign = len(rule_info.get("benign_signals") or []) > 0
    sig_hits = int(rule_info.get("significant_signal_count") or 0)
    ind_count = len(rule_info.get("indicators") or [])

    final_prob = ml_prob
    if sig_hits >= 2 and r_score >= 0.55:
        final_prob = max(final_prob, (1.0 - w_rule) * ml_prob + w_rule * r_score)
    elif sig_hits == 1 and r_score >= 0.30 and 0.35 <= ml_prob <= 0.65:
        final_prob = min(1.0, ml_prob + 0.35 * w_rule * r_score)

    if benign and ind_count == 0:
        final_prob = min(final_prob, ml_prob * 0.58)

    return max(0.0, min(1.0, final_prob))


def predict_message(text: str, bundle: ModelBundle, scan_type: str = "single") -> Dict[str, Any]:
    cleaned = (text or "").strip()
    ml_prob = float(bundle.pipeline.predict_proba([cleaned])[0][1])
    rule_info = analyze_rules(cleaned)
    final_spam_prob = compute_hybrid_probability(ml_prob, rule_info, bundle.hybrid_rule_weight)
    ham_prob = 1.0 - final_spam_prob

    if final_spam_prob >= bundle.high_threshold:
        verdict = "spam"
        normalized_label = "Spam"
        class_id = 1
        confidence = round(final_spam_prob * 100.0, 1)
    elif final_spam_prob <= bundle.low_threshold:
        verdict = "ham"
        normalized_label = "Not Spam"
        class_id = 0
        confidence = round(ham_prob * 100.0, 1)
    else:
        verdict = "uncertain"
        normalized_label = "Uncertain"
        class_id = -1
        confidence = round(max(final_spam_prob, ham_prob) * 100.0, 1)

    indicators = rule_info["indicators"]
    benign_signals = rule_info["benign_signals"]
    reasons: List[str] = [ind["label"] for ind in indicators[:6]]

    if verdict == "spam":
        if not reasons:
            reasons.append(f"Statistical NLP model scored high spam/smishing likelihood ({final_spam_prob:.1%})")
        scan_summary = (
            f"Classified as Spam ({final_spam_prob:.1%} spam probability). "
            "Treat links, phone numbers, and urgent requests in this message as untrusted."
        )
    elif verdict == "uncertain":
        if not reasons:
            reasons.append(
                f"Borderline probability ({final_spam_prob:.1%} spam) falls inside the uncertainty band "
                f"[{bundle.low_threshold:.0%}-{bundle.high_threshold:.0%}]"
            )
        scan_summary = (
            "Borderline signal — neither clearly safe nor clearly malicious. "
            "Verify the sender independently via an official app or website before acting."
        )
    else:
        if benign_signals:
            reasons = [b["label"] for b in benign_signals] + reasons
        elif not reasons:
            reasons.append("No phishing, scam, or coercive rule indicators triggered")
        scan_summary = (
            f"Classified as Not Spam ({ham_prob:.1%} ham probability). "
            "Remain cautious if the message requests sensitive credentials or unexpected transfers."
        )

    return {
        "verdict": verdict,
        "normalized_label": normalized_label,
        "class_id": class_id,
        "confidence": confidence,
        "spam_probability": round(final_spam_prob, 4),
        "ham_probability": round(ham_prob, 4),
        "ml_probability": round(ml_prob, 4),
        "rule_score": round(float(rule_info["rule_score"]), 4),
        "model_version": bundle.model_version,
        "scan_type": scan_type,
        "reasons": reasons[:6],
        "categories": rule_info["categories"],
        "indicators": [
            {
                "id": i["id"],
                "category": i["category"],
                "label": i["label"],
                "severity": i["severity"],
                "evidence": i["evidence"],
            }
            for i in indicators
        ],
        "benign_signals": [
            {
                "id": b["id"],
                "category": b["category"],
                "label": b["label"],
                "severity": b["severity"],
                "evidence": b["evidence"],
            }
            for b in benign_signals
        ],
        "extracted_urls": rule_info["urls"],
        "scan_summary": scan_summary,
        "disclaimer": DISCLAIMER,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
