from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List

import joblib
import nltk
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from nltk.corpus import stopwords
from nltk.stem import PorterStemmer

try:
    stopwords.words("english")
except LookupError:
    nltk.download("stopwords", quiet=True)

app = FastAPI(title="SpamGuard API", version="2.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

BASE_DIR = Path(__file__).resolve().parent
model      = joblib.load(BASE_DIR / "spam_model.pkl")
vectorizer = joblib.load(BASE_DIR / "vectorizer.pkl")

ps         = PorterStemmer()
stop_words = set(stopwords.words("english"))

SPAM_KEYWORDS = {
    "urgent", "verify", "otp", "blocked", "suspended", "claim", "prize",
    "winner", "won", "win", "winning", "free", "click", "link", "cash",
    "reward", "gift", "bonus", "lottery", "loan", "credit", "crypto",
    "investment", "income", "guaranteed", "offer", "refund", "bank",
    "account", "password", "update", "validate", "confirm", "limited",
    "sale", "discount", "bet", "betting", "1xbet", "upi", "kyc",
    "transaction", "call now", "act now", "apply now", "withdraw",
    "withdrawal", "crore", "lakh", "jackpot", "selected", "congratulations",
    "dear customer", "dear user", "activate", "expire", "deactivate",
    "unauthorized", "fraud", "suspicious", "redeem", "coupon", "promo",
}

URL_RE   = re.compile(r"https?://|www\.", re.IGNORECASE)
MONEY_RE = re.compile(r"(?:₹|rs\.?|inr|usd|\$|£)\s*\d+", re.IGNORECASE)
PHONE_RE = re.compile(r"\b(?:\+91[\-\s]?)?[6-9]\d{9}\b")
OTP_RE   = re.compile(r"\b\d{4,8}\b")


def clean(text: str) -> str:
    text = text.lower()
    text = re.sub(r"[^a-z\s]", " ", text)
    return " ".join(ps.stem(w) for w in text.split() if w not in stop_words)


def rule_prob(text: str) -> float:
    raw   = text.lower()
    score = 0.0

    hits = sum(1 for kw in SPAM_KEYWORDS if kw in raw)
    if hits >= 4:    score += 0.65
    elif hits == 3:  score += 0.55
    elif hits == 2:  score += 0.40
    elif hits == 1:  score += 0.22

    if URL_RE.search(raw):   score += 0.18
    if MONEY_RE.search(raw): score += 0.15
    if PHONE_RE.search(raw): score += 0.10
    if OTP_RE.search(raw):   score += 0.08
    if "otp" in raw or "verification code" in raw:                    score += 0.20
    if any(w in raw for w in ("urgent", "immediately", "act now")):   score += 0.12
    if "click" in raw and ("link" in raw or "now" in raw):            score += 0.10
    if any(w in raw for w in ("withdraw", "withdrawal")):             score += 0.20
    if any(w in raw for w in ("1xbet", "bet", "betting", "jackpot")): score += 0.25
    if any(w in raw for w in ("crore", "lakh", "won", "win", "winning")): score += 0.18

    return min(score, 1.0)


def ml_prob(text: str) -> float:
    features = vectorizer.transform([clean(text)])
    if hasattr(model, "predict_proba"):
        p = model.predict_proba(features)[0]
        return float(p[1] if len(p) > 1 else p[0])
    if hasattr(model, "decision_function"):
        s = float(model.decision_function(features)[0])
        return 1.0 / (1.0 + (2.718281828 ** -s))
    return 1.0 if int(model.predict(features)[0]) else 0.0


def get_reasons(text: str) -> List[str]:
    raw = text.lower()
    out = []
    if any(kw in raw for kw in SPAM_KEYWORDS):                                          out.append("Suspicious keywords")
    if URL_RE.search(raw):                                                               out.append("Contains a URL")
    if "otp" in raw or "verification code" in raw:                                      out.append("Mentions OTP")
    if any(w in raw for w in ("urgent", "immediately", "act now")):                     out.append("Urgent language")
    if MONEY_RE.search(raw):                                                             out.append("Mentions money")
    if PHONE_RE.search(raw):                                                             out.append("Contains phone number")
    if any(w in raw for w in ("prize","winner","lottery","reward","won","win","crore","lakh")): out.append("Prize / lottery claim")
    if any(w in raw for w in ("bet", "betting", "1xbet", "jackpot")):                   out.append("Betting-related terms")
    if any(w in raw for w in ("withdraw", "withdrawal")):                                out.append("Withdrawal request")
    return out[:6]


def final_decision(text: str) -> Dict[str, Any]:
    ml   = ml_prob(text)
    rule = rule_prob(text)

    combined = min((0.45 * ml) + (0.55 * rule), 1.0)
    is_spam  = combined >= 0.40
    conf     = combined if is_spam else (1.0 - combined)
    conf     = round(conf * 100)

    return {
        # spam.html reads these fields
        "prediction": "Spam" if is_spam else "Not Spam",
        "result":     "spam" if is_spam else "ham",
        "confidence": conf,                        # plain number e.g. 87
        "score":      round(combined, 3),
        "reasons":    get_reasons(text),
    }


class PredictRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=2000)


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok"}


# GET /predict?text=... — used by spam.html
@app.get("/predict")
def predict_get(text: str) -> Dict[str, Any]:
    if not text.strip():
        raise HTTPException(status_code=400, detail="Text cannot be empty")
    return final_decision(text.strip())


# POST /predict — also supported
@app.post("/predict")
def predict_post(payload: PredictRequest) -> Dict[str, Any]:
    return final_decision(payload.text.strip())