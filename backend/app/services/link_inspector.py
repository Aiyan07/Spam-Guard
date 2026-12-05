"""Safe URL & Link Inspector service.

Performs static structural, heuristic, and pattern analysis WITHOUT ever fetching,
navigating to, or scraping user-submitted URLs. Optional PhishTank reputation
lookups run strictly server-side only when explicitly enabled & configured.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List
from urllib.parse import urlparse

import httpx

from backend.app.core.config import Settings
from backend.app.ml.rules import HIGH_RISK_TLDS, IMPERSONATED_BRANDS, SHORTENER_DOMAINS

DANGEROUS_SCHEMES = frozenset({"javascript", "data", "vbscript", "file", "about"})
SUSPICIOUS_PATH_KEYWORDS = (
    "login", "signin", "verify", "kyc", "update", "confirm", "banking",
    "wallet", "otp", "password", "unlock", "suspend", "claim", "refund", "redeem",
)
URL_HOST_RE = re.compile(r"^[a-z0-9.-]+$", re.IGNORECASE)


def _check_phishtank(normalized_url: str, settings: Settings) -> Dict[str, Any]:
    if not settings.phishtank_enabled or not settings.phishtank_api_key:
        return {
            "provider": "PhishTank",
            "configured": False,
            "status": "unconfigured",
            "message": (
                "Reputation lookup not configured on server (set SPAMGUARD_PHISHTANK_ENABLED=true "
                "and SPAMGUARD_PHISHTANK_API_KEY in .env). Showing structural URL analysis only."
            ),
        }

    try:
        resp = httpx.post(
            "https://checkurl.phishtank.com/checkurl/",
            data={
                "url": normalized_url,
                "format": "json",
                "app_key": settings.phishtank_api_key,
            },
            headers={"User-Agent": "phishtank/spamguard-v3"},
            timeout=settings.phishtank_timeout_seconds,
        )
        if resp.status_code != 200:
            return {
                "provider": "PhishTank",
                "configured": True,
                "status": "unavailable",
                "message": f"PhishTank lookup returned HTTP {resp.status_code}; reputation could not be verified.",
            }
        payload = resp.json()
        results = payload.get("results") or {}
        if not results.get("in_database"):
            return {
                "provider": "PhishTank",
                "configured": True,
                "status": "not_found",
                "message": "URL is not currently listed in the PhishTank database (not a guarantee of safety).",
            }
        if results.get("valid"):
            return {
                "provider": "PhishTank",
                "configured": True,
                "status": "phishing",
                "message": "Reported as a verified phishing URL in PhishTank.",
            }
        return {
            "provider": "PhishTank",
            "configured": True,
            "status": "clean",
            "message": "Found in PhishTank but marked inactive/invalid; verify independently before opening.",
        }
    except Exception:
        return {
            "provider": "PhishTank",
            "configured": True,
            "status": "unavailable",
            "message": "Reputation lookup could not be completed due to network or provider timeout.",
        }


def inspect_url(raw_url: str, settings: Settings) -> Dict[str, Any]:
    s = (raw_url or "").strip()
    if not s or any(ch.isspace() for ch in s):
        raise ValueError("URL must be non-empty and contain no whitespace.")

    lower_s = s.lower()
    if ":" in lower_s:
        candidate_scheme = lower_s.split(":", 1)[0]
        if candidate_scheme in DANGEROUS_SCHEMES:
            raise ValueError(f"Unsupported or unsafe URL scheme '{candidate_scheme}:'.")

    normalized = s if "://" in s else f"https://{s}"
    try:
        parsed = urlparse(normalized)
    except ValueError as exc:
        raise ValueError("Malformed URL structure.") from exc

    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"Only http and https URLs are supported (got '{scheme}').")

    host = (parsed.hostname or "").lower()
    if not host or ("." not in host and not _is_ip(host)):
        raise ValueError("URL must contain a valid domain name or IP address.")
    if not _is_ip(host) and not URL_HOST_RE.match(host):
        raise ValueError("URL hostname contains invalid characters.")

    signals: List[Dict[str, str]] = []
    warnings: List[str] = []
    risk_points = 0

    is_https = scheme == "https"
    is_ip_based = _is_ip(host)
    is_shortened = host in SHORTENER_DOMAINS
    has_punycode = "xn--" in host
    has_userinfo = "@" in (parsed.netloc or "")
    tld = host.rsplit(".", 1)[-1] if "." in host and not is_ip_based else ""
    path_and_query = f"{parsed.path or ''}?{parsed.query or ''}".lower()

    if not is_https:
        risk_points += 18
        signals.append({
            "id": "no_https",
            "label": "Unencrypted HTTP scheme",
            "severity": "medium",
            "detail": "Traffic over plain HTTP is unencrypted and common in disposable phishing links.",
        })
        warnings.append("Connection does not enforce HTTPS encryption.")
    else:
        signals.append({
            "id": "uses_https",
            "label": "Uses HTTPS scheme",
            "severity": "info",
            "detail": "HTTPS encrypts transport, though phishing sites also frequently obtain TLS certificates.",
        })

    if is_ip_based:
        risk_points += 45
        signals.append({
            "id": "ip_based_host",
            "label": "Direct IP address host",
            "severity": "high",
            "detail": f"Host uses raw IP '{host}' instead of a registered domain name.",
        })
        warnings.append("Legitimate consumer services rarely send raw IP links via SMS.")

    if is_shortened:
        risk_points += 28
        signals.append({
            "id": "url_shortener",
            "label": "Shortened URL service",
            "severity": "medium",
            "detail": f"Shortener '{host}' masks the true landing domain.",
        })
        warnings.append("Destination is hidden behind a URL shortener; do not open without expanding safely.")

    if has_userinfo:
        risk_points += 35
        signals.append({
            "id": "userinfo_at_sign",
            "label": "Contains '@' userinfo obfuscation",
            "severity": "high",
            "detail": "Embedded '@' in authority can trick readers into misreading the real target host.",
        })

    if has_punycode:
        risk_points += 30
        signals.append({
            "id": "punycode_idn",
            "label": "Punycode internationalized domain (xn--)",
            "severity": "high",
            "detail": "Punycode domains can be used for look-alike homograph spoofing.",
        })

    if parsed.port and parsed.port not in {80, 443}:
        risk_points += 20
        signals.append({
            "id": "nonstandard_port",
            "label": f"Non-standard port ({parsed.port})",
            "severity": "medium",
            "detail": "Consumer links rarely specify non-standard TCP ports.",
        })

    if tld in HIGH_RISK_TLDS:
        risk_points += 22
        signals.append({
            "id": "high_risk_tld",
            "label": f"High-abuse TLD (.{tld})",
            "severity": "medium",
            "detail": f"Top-level domain '.{tld}' appears disproportionately in smishing campaigns.",
        })

    labels = [p for p in host.split(".") if p]
    if len(labels) >= 4 and not is_ip_based:
        risk_points += 15
        signals.append({
            "id": "deep_subdomains",
            "label": f"Multiple nested subdomains ({len(labels)} labels)",
            "severity": "medium",
            "detail": "Excessive subdomains can mimic legitimate brand prefixes before an unrelated root domain.",
        })

    if host.count("-") >= 2:
        risk_points += 14
        signals.append({
            "id": "hyphenated_domain",
            "label": "Multiple hyphens in domain",
            "severity": "low",
            "detail": "Hyphen-stuffed domains (e.g., brand-verify-alert) are common in phishing kits.",
        })

    for brand in IMPERSONATED_BRANDS:
        if brand in host and not (
            host == f"{brand}.com"
            or host.endswith(f".{brand}.com")
            or host == f"{brand}.in"
            or host.endswith(f".{brand}.in")
        ):
            risk_points += 32
            signals.append({
                "id": "brand_impersonation",
                "label": f"Possible brand look-alike ({brand})",
                "severity": "high",
                "detail": f"Hostname contains '{brand}' on an unverified or third-party domain '{host}'.",
            })
            warnings.append(f"Verify directly on the official '{brand}' app or website instead of this domain.")
            break

    matched_kw = [kw for kw in SUSPICIOUS_PATH_KEYWORDS if kw in path_and_query]
    if matched_kw:
        risk_points += min(20, 7 * len(matched_kw))
        signals.append({
            "id": "phishing_path_keywords",
            "label": "Action/credential keywords in URL path",
            "severity": "medium",
            "detail": f"Observed terms: {', '.join(matched_kw[:5])}",
        })

    if len(normalized) > 95:
        risk_points += 8
        signals.append({
            "id": "long_url",
            "label": f"Unusually long URL ({len(normalized)} chars)",
            "severity": "low",
            "detail": "Long query strings or redirect parameters can obscure tracking or payload data.",
        })

    reputation = _check_phishtank(normalized, settings)
    if reputation["status"] == "phishing":
        risk_points = max(risk_points, 92)
        warnings.append("PhishTank flagged this URL as active phishing.")

    risk_score = min(100, risk_points)
    if risk_score >= 55:
        risk_level = "high"
    elif risk_score >= 25:
        risk_level = "medium"
    else:
        risk_level = "low"

    return {
        "input_url": s,
        "normalized_url": normalized,
        "scheme": scheme,
        "domain": host,
        "tld": tld or ("ip" if is_ip_based else ""),
        "path": parsed.path or "/",
        "is_https": is_https,
        "is_ip_based": is_ip_based,
        "is_shortened": is_shortened,
        "has_punycode": has_punycode,
        "has_userinfo": has_userinfo,
        "risk_level": risk_level,
        "risk_score": risk_score,
        "signals": signals,
        "reputation": reputation,
        "warnings": warnings,
        "disclaimer": (
            "Static URL structure analysis does not fetch or execute the target webpage. "
            "Low structural risk does not prove a website is legitimate."
        ),
    }


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False
