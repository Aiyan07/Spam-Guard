"""Structured, explainable multi-signal rule engine for message security.

Designed to complement calibrated ML probabilities with explicit, observable
indicators across Financial, Phishing, Promotional, and Social Engineering
categories while suppressing false positives on benign bank/OTP/order alerts.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, asdict
from typing import Any, Dict, List
from urllib.parse import urlparse

SHORTENER_DOMAINS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rb.gy", "cutt.ly", "tiny.cc", "shorturl.at", "tx.vc", "shrtlink.net",
    "rebrand.ly", "s.id", "t.ly", "v.gd", "clck.ru", "short.io", "url.zip",
})

HIGH_RISK_TLDS = frozenset({
    "top", "xyz", "vip", "club", "click", "loan", "win", "icu", "work",
    "cam", "buzz", "cfd", "sbs", "gq", "tk", "ml", "ga", "cf", "rest",
})

IMPERSONATED_BRANDS = (
    "hdfc", "icici", "sbi", "axis", "kotak", "paytm", "phonepe", "gpay",
    "upi", "usps", "ups", "fedex", "dhl", "royalmail", "amazon", "flipkart",
    "paypal", "apple", "icloud", "netflix", "irs", "hmrc", "binance", "coinbase",
)

URL_EXTRACT_RE = re.compile(
    r"(https?://[^\s<>\"']+|www\.[^\s<>\"']+)",
    re.IGNORECASE,
)
DOMAIN_ONLY_RE = re.compile(
    r"\b([a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.(?:com|net|org|in|co\.uk|uk|us|top|xyz|info|vip|cc|io|me|ly|vc|biz|online|site|club|link|click|live|shop|sbs|cfd))\b",
    re.IGNORECASE,
)
IP_HOST_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

# Financial / Account threats
RE_OTP_SOLICIT = re.compile(
    r"\b(?:verify|share|confirm|submit|enter|send|update|provide|validate)\b[^.!?\n]{0,36}\b(?:otp|one[- ]time password|verification code|security code|pin|cvv)\b"
    r"|\b(?:otp|verification code)\b[^.!?\n]{0,30}\b(?:to verify|to confirm|to unblock|to activate|here)\b",
    re.IGNORECASE,
)
RE_KYC_SUSPENSION = re.compile(
    r"\b(?:kyc|pan|aadhaar|account|a/c|bank|upi|wallet|card|sim|service|id)\b[^.!?\n]{0,45}\b(?:suspend(?:ed)?|block(?:ed)?|deactivat(?:e|ed)|freez(?:e|en)|frozen|terminat(?:e|ed)|expir(?:e|ed|ing)|lock(?:ed)?|hold|restrict(?:ed)?|compromised|disabled)\b",
    re.IGNORECASE,
)
RE_UPI_OR_FEE_LURE = re.compile(
    r"\b(?:pay|send|transfer|approve|scan|deposit)\b[^.!?\n]{0,36}\b(?:upi|qr|collect|rs\.?\s*1\b|verification fee|processing fee|shipping fee|customs fee|redelivery fee|handling fee)\b"
    r"|\b(?:shipping|customs|delivery|processing)\s+fee\b[^.!?\n]{0,25}\b(?:rs\.?|inr|\$|£|€|\d)\b",
    re.IGNORECASE,
)
RE_REFUND_CLAIM = re.compile(
    r"\b(?:overcharged|tax refund|unclaimed|refund(?:ed)?|rebate|compensation)\b[^.!?\n]{0,45}\b(?:claim|click|visit|verify|follow|link|http|www)\b",
    re.IGNORECASE,
)
RE_CREDENTIAL_ASK = re.compile(
    r"\b(?:update|verify|confirm|re-?enter|reset|validate)\b[^.!?\n]{0,32}\b(?:password|passcode|login|credentials|card details|billing|pin|ssn)\b",
    re.IGNORECASE,
)

# Promotional / Financial Lures
RE_PRIZE_CLAIM = re.compile(
    r"\b(?:congratulations|lucky winner|bumper prize|jackpot|lottery|sweepstakes|selected to (?:win|receive))\b"
    r"|\b(?:you(?:'ve| have)? won|claim your (?:prize|reward|gift|bonus|iphone|voucher))\b",
    re.IGNORECASE,
)
RE_BETTING_CASINO = re.compile(
    r"\b(?:1xbet|bet365|dream11|casino|free spins|wagering|gambling|betting bonus|guaranteed profit|double your money)\b",
    re.IGNORECASE,
)
RE_UNREALISTIC_MONEY = re.compile(
    r"\b(?:crore|lakh)\b[^.!?\n]{0,35}\b(?:won|win|prize|reward|withdraw|claim|bonus|1xbet|lottery)\b"
    r"|\b(?:guaranteed|100%)\s+(?:return|income|profit|approval|loan)\b",
    re.IGNORECASE,
)
RE_CRYPTO_LURE = re.compile(
    r"\b(?:crypto|bitcoin|usdt|ethereum|forex|trading signals?)\b[^.!?\n]{0,40}\b(?:guaranteed|earn|profit|withdraw|vip|join|investment)\b",
    re.IGNORECASE,
)

# Social Engineering & Job / Delivery scams
RE_URGENCY = re.compile(
    r"\b(?:urgent(?:ly)?|act now|immediate(?:ly)?|final notice|last warning|within \d+ hours?|action required|expires? today|avoid suspension)\b",
    re.IGNORECASE,
)
RE_DELIVERY_LURE = re.compile(
    r"\b(?:package|parcel|delivery|shipment|courier|usps|fedex|dhl|royal mail|post office)\b[^.!?\n]{0,50}\b(?:redeliver|reschedule|unpaid|fee|held|customs|incomplete address|click|verify)\b",
    re.IGNORECASE,
)
RE_JOB_TASK_SCAM = re.compile(
    r"\b(?:part[- ]?time job|work from home|online task|liking (?:youtube|instagram|videos?)|hotel review|daily income|earn (?:rs\.?|inr|\$|£)?\s*\d{3,}\s*(?:daily|per day|/day|weekly))\b",
    re.IGNORECASE,
)
RE_OFFPLATFORM_CONTACT = re.compile(
    r"\b(?:whatsapp|telegram|text|call)\b[^.!?\n]{0,25}(?:\+?\d{1,3}[\s.-]?)?[6-9]\d{9}\b"
    r"|\b(?:whatsapp|telegram)\s+(?:me|now|on|at)\b",
    re.IGNORECASE,
)
RE_FAMILY_IMPERSONATION = re.compile(
    r"\b(?:hi (?:mum|mom|dad)|stuck abroad|lost my phone|dropped my phone|this is my new number|send money (?:asap|urgently))\b",
    re.IGNORECASE,
)
RE_CLICK_HERE_ACTION = re.compile(
    r"\b(?:click|tap|visit|open)\s+(?:here|this link|the link|below|now)\b",
    re.IGNORECASE,
)

# Benign / Legitimate Context Dampeners
RE_BENIGN_OTP_WARNING = re.compile(
    r"\b(?:do not|don't|never)\s+share\b[^.!?\n]{0,30}\b(?:otp|pin|password|code|cvv|anyone)\b"
    r"|\bvalid for \d+\s*(?:min|minutes|secs|seconds)\b",
    re.IGNORECASE,
)
RE_BENIGN_TXN_FORMAT = re.compile(
    r"\b(?:debited|credited)\s+(?:from|to|in)\s+(?:your\s+)?(?:a/c|acct|account)\s*(?:xx|\*\*|x+\d{2,4}|\*+\d{2,4})"
    r"|\b(?:upi\s+ref(?:\s*no)?|utr\s*(?:no|#)?|avl\.?\s*bal(?:ance)?|available\s+bal(?:ance)?)\b"
    r"|\border\s*#[a-z0-9-]+\s+has been\s+(?:delivered|dispatched|shipped|confirmed)\b",
    re.IGNORECASE,
)


@dataclass
class TriggeredIndicator:
    id: str
    category: str
    label: str
    severity: str  # "high" | "medium" | "low" | "safe_context"
    weight: float
    evidence: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def extract_urls(text: str) -> List[str]:
    """Extract unique HTTP/WWW URLs (and domain-only references if explicit URL absent)."""
    urls: List[str] = []
    seen = set()
    for m in URL_EXTRACT_RE.finditer(text or ""):
        u = m.group(1).rstrip(".,);:\"'")
        low = u.lower()
        if low not in seen:
            seen.add(low)
            urls.append(u)
    if not urls:
        for m in DOMAIN_ONLY_RE.finditer(text or ""):
            dom = m.group(1).lower()
            if dom not in seen:
                seen.add(dom)
                urls.append(dom)
    return urls[:10]


def _inspect_url_signals(urls: List[str]) -> List[TriggeredIndicator]:
    out: List[TriggeredIndicator] = []
    if not urls:
        return out
    for u in urls[:3]:
        try:
            parsed = urlparse(u if "://" in u else f"http://{u}")
            host = (parsed.hostname or "").lower()
        except ValueError:
            out.append(TriggeredIndicator(
                id="malformed_url",
                category="phishing",
                label="Malformed or obfuscated URL structure",
                severity="medium",
                weight=0.22,
                evidence=u[:80],
            ))
            continue
        if not host:
            continue
        if IP_HOST_RE.match(host):
            out.append(TriggeredIndicator(
                id="ip_based_url",
                category="phishing",
                label="IP-based URL detected",
                severity="high",
                weight=0.35,
                evidence=host,
            ))
            continue
        if host in SHORTENER_DOMAINS:
            out.append(TriggeredIndicator(
                id="shortened_url",
                category="phishing",
                label="Shortened URL hides final destination",
                severity="medium",
                weight=0.20,
                evidence=host,
            ))
        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        if tld in HIGH_RISK_TLDS:
            out.append(TriggeredIndicator(
                id="high_risk_tld",
                category="phishing",
                label=f"High-risk top-level domain (.{tld})",
                severity="medium",
                weight=0.18,
                evidence=host,
            ))
        for brand in IMPERSONATED_BRANDS:
            if brand in host and not (host == f"{brand}.com" or host.endswith(f".{brand}.com") or host == f"{brand}.in" or host.endswith(f".{brand}.in")):
                out.append(TriggeredIndicator(
                    id="brand_lookalike_domain",
                    category="phishing",
                    label=f"Potential brand look-alike domain ({brand})",
                    severity="high",
                    weight=0.30,
                    evidence=host,
                ))
                break
        if u.lower().startswith("http://"):
            out.append(TriggeredIndicator(
                id="insecure_http_url",
                category="phishing",
                label="Unencrypted HTTP link",
                severity="low",
                weight=0.06,
                evidence=u[:80],
            ))
    if not out:
        out.append(TriggeredIndicator(
            id="contains_url",
            category="phishing",
            label="Contains external link",
            severity="low",
            weight=0.04,
            evidence=urls[0][:80],
        ))
    return out


def analyze_rules(text: str) -> Dict[str, Any]:
    """Run all structured rules and return normalized risk score + explainable evidence."""
    raw = text or ""
    indicators: List[TriggeredIndicator] = []
    urls = extract_urls(raw)

    pattern_specs = [
        ("otp_solicitation", "financial", "Requests OTP or verification code disclosure", "high", 0.34, RE_OTP_SOLICIT),
        ("kyc_suspension_threat", "financial", "Account/KYC suspension or blocking claim", "high", 0.32, RE_KYC_SUSPENSION),
        ("upi_payment_lure", "financial", "Suspicious payment, UPI, or fee request", "high", 0.30, RE_UPI_OR_FEE_LURE),
        ("refund_claim", "financial", "Unexpected refund or rebate claim", "medium", 0.22, RE_REFUND_CLAIM),
        ("credential_ask", "phishing", "Requests password, PIN, or login credentials", "high", 0.34, RE_CREDENTIAL_ASK),
        ("delivery_lure", "phishing", "Delivery redelivery or unpaid parcel fee lure", "high", 0.28, RE_DELIVERY_LURE),
        ("prize_claim", "promotional", "Prize, lottery, or giveaway claim", "high", 0.30, RE_PRIZE_CLAIM),
        ("betting_casino", "promotional", "Gambling, betting, or casino promotion", "high", 0.32, RE_BETTING_CASINO),
        ("unrealistic_money", "promotional", "Unrealistic monetary reward or guaranteed return", "medium", 0.24, RE_UNREALISTIC_MONEY),
        ("crypto_lure", "promotional", "Cryptocurrency or trading profit solicitation", "medium", 0.24, RE_CRYPTO_LURE),
        ("job_task_scam", "social_engineering", "Task-based work-from-home or daily payout lure", "high", 0.34, RE_JOB_TASK_SCAM),
        ("offplatform_contact", "social_engineering", "Directs user to external phone/WhatsApp/Telegram", "medium", 0.22, RE_OFFPLATFORM_CONTACT),
        ("family_impersonation", "social_engineering", "Family emergency or new-number impersonation", "high", 0.32, RE_FAMILY_IMPERSONATION),
        ("urgency_pressure", "social_engineering", "Coercive urgency or deadline pressure", "medium", 0.14, RE_URGENCY),
        ("click_action_lure", "phishing", "Direct click-link call to action", "low", 0.10, RE_CLICK_HERE_ACTION),
    ]

    for rid, cat, lbl, sev, weight, regex in pattern_specs:
        m = regex.search(raw)
        if m:
            indicators.append(TriggeredIndicator(
                id=rid,
                category=cat,
                label=lbl,
                severity=sev,
                weight=weight,
                evidence=m.group(0).strip()[:80],
            ))

    indicators.extend(_inspect_url_signals(urls))

    # Deduplicate by indicator ID keeping highest weight
    dedup: Dict[str, TriggeredIndicator] = {}
    for ind in indicators:
        if ind.id not in dedup or ind.weight > dedup[ind.id].weight:
            dedup[ind.id] = ind
    risk_indicators = list(dedup.values())

    # Benign context checks
    benign_indicators: List[TriggeredIndicator] = []
    m_warn = RE_BENIGN_OTP_WARNING.search(raw)
    if m_warn:
        benign_indicators.append(TriggeredIndicator(
            id="benign_security_advisory",
            category="safe_context",
            label="Includes standard 'do not share OTP/PIN' security warning",
            severity="safe_context",
            weight=-0.28,
            evidence=m_warn.group(0).strip()[:80],
        ))
    m_txn = RE_BENIGN_TXN_FORMAT.search(raw)
    if m_txn:
        benign_indicators.append(TriggeredIndicator(
            id="benign_receipt_format",
            category="safe_context",
            label="Matches standard masked transaction/order notification format",
            severity="safe_context",
            weight=-0.24,
            evidence=m_txn.group(0).strip()[:80],
        ))

    # Multi-signal scoring: a single low/medium signal alone should not overwhelm ML
    risk_sum = sum(i.weight for i in risk_indicators)
    categories_hit = {i.category for i in risk_indicators if i.weight >= 0.10}
    has_high_url = any(i.id in {"ip_based_url", "brand_lookalike_domain", "shortened_url"} for i in risk_indicators)

    # Synergy bonus only when >=2 distinct high/medium indicators co-occur
    significant_hits = sum(1 for i in risk_indicators if i.weight >= 0.14)
    if significant_hits >= 3:
        risk_sum += 0.18
    elif significant_hits == 2 or (len(categories_hit) >= 2 and has_high_url):
        risk_sum += 0.10
    elif significant_hits == 0 and len(risk_indicators) <= 1:
        # Single weak signal (e.g., plain URL or "click here" alone) stays very low
        risk_sum *= 0.6

    benign_offset = sum(i.weight for i in benign_indicators)
    # Do not let benign advisory mask explicit malicious phishing URLs or OTP solicitation
    if any(i.id in {"ip_based_url", "brand_lookalike_domain", "otp_solicitation"} for i in risk_indicators):
        benign_offset *= 0.25

    rule_score = max(0.0, min(1.0, risk_sum + benign_offset))

    return {
        "rule_score": round(rule_score, 4),
        "significant_signal_count": significant_hits,
        "categories": sorted(categories_hit),
        "urls": urls,
        "indicators": [i.to_dict() for i in risk_indicators],
        "benign_signals": [i.to_dict() for i in benign_indicators],
    }
