# SpamGuard API Reference (v3.0.0)

Base URL: `http://127.0.0.1:8000`

## Health

### `GET /health`
Returns server readiness, loaded model version, and SQLite connectivity.

**Response (`200 OK`)**:
```json
{
  "status": "ok",
  "app": "SpamGuard",
  "version": "3.0.0",
  "model_loaded": true,
  "model_version": "spamguard-sms-v3.0.0",
  "database_ok": true
}
```

## Prediction

### `POST /predict`
Classifies a single message (`1..2000` characters) using the calibrated Word+Char TF-IDF Logistic Regression pipeline and explainable multi-signal rule engine.

**Request**:
```json
{
  "text": "URGENT! Verify OTP 847291 immediately at http://bit.ly/bank-kyc",
  "save_history": true
}
```

**Response (`200 OK`)**:
- `verdict`: `"spam" | "ham" | "uncertain"`
- `normalized_label`: `"Spam" | "Not Spam" | "Uncertain"`
- `class_id`: `1` (Spam), `0` (Ham), `-1` (Uncertain)
- `confidence`: percentage certainty (`0..100`)
- `spam_probability`, `ham_probability`, `ml_probability`, `rule_score`
- `reasons`, `categories`, `indicators`, `benign_signals`, `extracted_urls`, `scan_summary`, `disclaimer`

**Errors**: `422 Unprocessable Entity` (empty or >2000 chars), `413 Payload Too Large`, `429 Too Many Requests`.

### `POST /predict/batch`
Classifies `1..100` messages in one request. Individual invalid items return `status: "error"` without breaking valid items in the batch.

## History (SQLite)

- `GET /history` — Query parameters: `q`, `verdict` (`all|spam|ham|uncertain`), `date_from`, `date_to`, `limit` (`1..200`), `offset`. (Browser requests sending `Accept: text/html` without `application/json` receive the History UI page; API requests receive JSON.)
- `GET /history/{id}` — Full scan record detail (`404` if missing).
- `DELETE /history/{id}` — Delete a single record (`404` if missing).
- `POST /history/bulk-delete` — Body: `{"ids": ["uuid1", "uuid2"]}`.
- `DELETE /history` — Clear all stored history records.
- `GET /history/export` — Streams filtered records as CSV with formula-injection neutralization.

## Analytics & Transparency

- `GET /analytics/summary` — Real KPI counts, percentages, daily UTC trends, and top indicator categories computed exclusively from SQLite records.
- `GET /model/info` — Active model configuration, validation model comparison, untouched test metrics, per-source test breakdown, unseen NCSU positive eval, and separate email experiment metrics.
- `GET /datasets/info` — Verified dataset manifest and dataset quality report.

## Link Inspector

### `POST /links/inspect`
Body: `{"url": "http://192.168.1.5/upi"}`
Performs static structural URL validation and pattern analysis (never visits, fetches, or scrapes submitted URLs). Optional server-side PhishTank lookup runs only when `SPAMGUARD_PHISHTANK_ENABLED=true` and `SPAMGUARD_PHISHTANK_API_KEY` are configured in `.env`.
