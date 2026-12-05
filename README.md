# SpamGuard v3 — AI-Powered Spam, Scam & Phishing Detection Platform

![Python](https://img.shields.io/badge/Python-3.11%2B-0E8C7F?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-0E8C7F?style=flat-square&logo=fastapi&logoColor=white)
![Scikit-Learn](https://img.shields.io/badge/Scikit--Learn-TF--IDF%20%2B%20LogReg-1E8A4C?style=flat-square)
![SQLite](https://img.shields.io/badge/Database-SQLite%20WAL-16201B?style=flat-square&logo=sqlite&logoColor=white)
![Test Accuracy](https://img.shields.io/badge/Untouched%20Test%20Accuracy-96.35%25-0E8C7F?style=flat-square)

**SpamGuard** is an end-to-end, local-first AI message security platform that classifies suspicious SMS and text messages into **Not Spam**, **Spam**, or **Uncertain**. It pairs a calibrated **Word + Character TF-IDF Logistic Regression** classifier with an **explainable multi-signal security rule engine**, a **SQLite audit log**, **batch CSV screening**, and a **static URL Link Inspector** — all served via a modular FastAPI backend and a 9-page light glassmorphic web interface.

> **Important:** SpamGuard runs a deterministic statistical NLP pipeline locally on CPU — **not** a generative LLM or paid external API. Automated predictions indicate risk signals and are never a guarantee of safety; never share OTPs, passwords, PINs, or approve unexpected UPI/payment requests.

---

## Key Capabilities & 9-Page Web Workspace

| Route | Page | Purpose |
|---|---|---|
| `/` | **Overview** | Platform intro, live engine status, quick-launch detector samples, 3-layer defense summary |
| `/detect` | **Detector** | Primary workspace: clipboard paste, scanning animations, 3-way verdicts (`Spam` / `Not Spam` / `Uncertain`), confidence bar, rule evidence, extracted URLs, recent DB preview |
| `/batch-scan` | **Batch Scanner** | Multi-line paste or client-side CSV upload (up to 100 messages), per-item error isolation, search/filter, formula-safe CSV export |
| `/history` | **History** | SQLite-backed scan audit log with full-text search, verdict/date filters, record detail modal, single/bulk/clear delete confirmations, CSV export |
| `/analytics` | **Analytics** | Real KPIs, verdict distribution bar, triggered indicator categories, and daily UTC activity trends computed directly from SQLite |
| `/link-inspector` | **Link Inspector** | Static URL parsing (raw IP hosts, URL shorteners, punycode `xn--`, `@` userinfo, high-risk TLDs, brand look-alikes) without visiting or scraping links; optional backend-only PhishTank lookup |
| `/model-data` | **Model & Datasets** | Interactive probability threshold scale, visual 2×2 confusion matrix, SVG benchmark/cross-source charts, dataset label balance bars, and known limitations |
| `/how-it-works` | **How It Works** | End-to-end training & live inference workflow diagrams plus NLP/TF-IDF/LogReg/rule explanations |
| `/about` | **About & Help** | Author profile & links, live model snapshot, platform walkthrough, and interactive FAQ accordion |

---

## System Architecture

```mermaid
flowchart LR
    U[9-Page Frosted UI] -->|POST JSON| API[FastAPI + SecurityMiddleware]
    API --> PRE[Shared Entity Normalization\ntok_url / tok_phone / tok_money / tok_num]
    PRE --> VEC[FeatureUnion TF-IDF\nWord 1-2 + Char 3-5]
    VEC --> CLF[Logistic Regression\ncalibrated probability]
    API --> RULES[Multi-Signal Rule Engine\nFinancial / Phishing / Promo / Social Eng]
    CLF --> HYB[Asymmetric Hybrid Safeguard\nw_rule = 0.15 + Band 0.35-0.65]
    RULES --> HYB
    HYB --> DB[(SQLite WAL\nscan_history)]
    HYB --> U
```

### What Changed from Legacy v2 → v3

1. **Eliminated Train/Serving Skew & Data Leakage:** Unified preprocessing in [`backend/app/ml/preprocessing.py`](backend/app/ml/preprocessing.py) replaces mismatched regexes (`[^a-z\s]` vs `[^a-zA-Z0-9\s]`), runs completely offline without runtime NLTK downloads, and strictly fits vectorizers on training splits only.
2. **Fixed Rule-Engine Substring False Positives:** Replaced naive `kw in raw` substring checks (which flagged benign text like *"meet at the bank between 2 and 4"* because `"bet"` matched `"between"` and `"won"` matched `"wonderful"`) with word-boundary multi-signal regexes and benign-context dampening in [`backend/app/ml/rules.py`](backend/app/ml/rules.py).
3. **Real SQLite Persistence & Analytics:** Replaced browser `localStorage`-only history with indexed SQLAlchemy ORM storage ([`backend/app/database/`](backend/app/database/repository.py)).
4. **Hardened Web Security:** Removed `GET /predict?text=...` query-string message exposure, restricted CORS, enforced `512 KB` body caps and sliding-window rate limits, added `Content-Security-Policy` (`script-src 'self'`), eliminated `innerHTML` with untrusted inputs, escaped SQL `LIKE` wildcards, and neutralized CSV formula injection (`=`, `+`, `-`, `@`).

---

## Audited Datasets & Leak-Free Splits

All corpora were audited for schema consistency, label casing, channel isolation (SMS vs. Email vs. Chat), exact duplicates, and cross-dataset template fingerprints in [`datasets/ingest_pipeline.py`](datasets/ingest_pipeline.py). See [`datasets/reports/dataset_quality_report.md`](datasets/reports/dataset_quality_report.md) for the complete audit.

| Dataset | Channel | Raw Rows | Usable (Dedup) | Ham (`0`) | Spam / Phishing (`1`) | Role in SpamGuard |
|---|---|---:|---:|---:|---:|---|
| **UCI SMS Spam Collection** | SMS | 5,574 | 5,159 | 4,517 | 642 | Benchmark SMS train/val/test |
| **Mishra & Soni (2022)** | SMS | 5,971 | 5,831 | 4,834 | 997 | Ham/Spam/Smishing (deduped against UCI) |
| **Scam-Shield SMS** | SMS | 32,385 | 32,385 | 12,240 | 20,145 | Real SMS + weighted service ham; val/test untouched |
| **NCSU Phishing Campaigns (EN)** | SMS | 34,801 | 27,616 | 0 | 27,616 | Positive-only phishing recall & URL research |
| **Balanced 2025 (`Dataset_10191`)** | SMS | 10,191 | 7,411 | 3,393 | 4,018 | Augmentation-only experiment (excluded from eval) |
| **SpamAssassin + Scam-Shield Email** | Email | 13,699 | 13,649 | 8,219 | 5,430 | Isolated email-channel experiment |

- **Zero Exact-Hash & Template-Fingerprint Leakage Verified:** `890` UCI rows matching Scam-Shield eval templates were removed from training before splitting.
- **Selected Training Subset:** `17,634` rows (`12,722` real SMS @ weight `1.0` + `4,912` legitimate service/OTP/receipt ham @ weight `0.35`).
- **Validation (`sms_val.csv`):** `1,983` real SMS (`854` Ham, `1,129` Spam).
- **Untouched Test (`sms_test.csv`):** `2,055` real SMS (`875` Ham, `1,180` Spam).

---

## Model Benchmarks & Evaluation

Full numbers in [`artifacts/metadata/model_evaluation_report.md`](artifacts/metadata/model_evaluation_report.md) and [`artifacts/metadata/model_metadata.json`](artifacts/metadata/model_metadata.json).

### Validation Comparison (`sms_val.csv`, `n = 1,983` real SMS)

| Experiment | Train Rows | Accuracy | Macro F1 | Spam Recall | Spam Precision | ROC-AUC | Brier |
|---|---:|---:|---:|---:|---:|---:|---:|
| `multinomial_nb_word` | 29,534 | 90.67% | 90.37% | 95.22% | 89.14% | 0.9708 | 0.0716 |
| `logreg_word` | 29,534 | 91.88% | 91.76% | 91.32% | 94.24% | 0.9768 | 0.0610 |
| `logreg_word_char` | 29,534 | 95.06% | 94.98% | 94.60% | 96.65% | 0.9875 | 0.0417 |
| `linear_svc_word_char_calibrated` | 29,534 | 94.91% | 94.81% | 95.31% | 95.73% | 0.9847 | 0.0445 |
| `logreg_word_char_plus_aug2025` | 33,185 | 95.16% | 95.08% | 94.60% | 96.83% | 0.9881 | 0.0411 |
| `logreg_word_char_weighted_all` | 29,534 | 96.32% | 96.24% | 97.25% | 96.32% | 0.9904 | 0.0348 |
| `linear_svc_word_char_real_only` | 12,722 | 96.52% | 96.44% | 98.32% | 95.69% | 0.9905 | 0.0276 |
| `logreg_word_char_real_only` | 12,722 | 96.92% | 96.85% | 98.23% | 96.43% | 0.9923 | 0.0290 |
| **`logreg_word_char_real_plus_service_ham`** *(Selected)* | **17,634** | **96.42%** | **96.35%** | **96.99%** | **96.73%** | **0.9903** | **0.0334** |

### Untouched Test Performance (`spamguard-sms-v3.0.0`)

- **Hybrid (`w_rule = 0.15`, `n = 2,055`):** Accuracy **`96.35%`** | Macro F1 **`96.27%`** | Spam Recall **`96.78%`** | Spam Precision **`96.86%`** | ROC-AUC **`0.9926`** | PR-AUC **`0.9937`** (`TP=1,142, TN=838, FP=37, FN=38`)
- **Decided-Only (excluding `[0.35, 0.65]` uncertain band, `n = 1,961`):** Accuracy **`97.96%`** | Macro F1 **`97.91%`** | Spam Recall **`98.41%`**
- **Unseen NCSU Phishing Positive Eval (`n = 3,000` sample):** `90.53%` recall at `0.50` (`95.07%` flagged Spam or Uncertain)
- **Isolated Email Experiment (`n = 2,726` test):** Accuracy **`98.75%`** | Macro F1 **`98.69%`** | Spam Recall **`97.94%`** | ROC-AUC **`0.9991`**

---

## Quick Start & Commands

### Windows One-Click Launch
```bat
run.bat
```
Run automated tests before starting the server:
```bat
run.bat --test
```

### Manual Setup & Run
```powershell
# 1. Install dependencies
python -m pip install -r requirements.txt

# 2. Optional: configure environment (.env) for custom port or backend PhishTank key
copy .env.example .env

# 3. Run unit & integration test suite (19 tests)
python -m pytest backend\tests\ -v

# 4. Launch SpamGuard
python -m uvicorn api:app --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000/` in your browser.

### Reproducing Dataset Ingestion & Model Training (Optional)
Pre-trained v3 artifacts are already included in `artifacts/models/`. To re-download raw external datasets and retrain from scratch:
```powershell
python datasets\acquire_datasets.py
python datasets\ingest_pipeline.py
python ml\train_and_evaluate.py
```

---

## API Endpoints

See [`docs/API.md`](docs/API.md) for request/response schemas:

- `GET /health` — Backend readiness, loaded model version, and SQLite health
- `POST /predict` & `POST /predict/batch` — Single and bulk (`1..100`) prediction with per-item error isolation
- `GET /history`, `GET /history/{id}`, `GET /history/export`, `DELETE /history/{id}`, `POST /history/bulk-delete`, `DELETE /history`
- `GET /analytics/summary`, `GET /model/info`, `GET /datasets/info`
- `POST /links/inspect` — Static URL security inspection

---

## Project Structure

```text
SpamGuard/
├── api.py                         # Compatibility FastAPI entrypoint (`uvicorn api:app`)
├── run.bat                        # Windows one-click startup script
├── requirements.txt
├── .env.example
├── backend/
│   ├── app/
│   │   ├── main.py                # FastAPI factory, lifespan, middleware, page routes
│   │   ├── core/                  # Settings, privacy-safe logging, ASGI security middleware
│   │   ├── ml/                    # Shared preprocessing, model loader, rule engine, predictor
│   │   ├── schemas/               # Pydantic v2 schemas
│   │   ├── database/              # SQLite WAL engine, ORM models, query/export repository
│   │   ├── services/              # Link Inspector & transparency services
│   │   └── api/                   # Modular endpoint routers
│   └── tests/                     # Core ML/DB/security unit tests + ASGI integration tests
├── frontend/
│   ├── pages/                     # 9 HTML5 pages
│   └── assets/                    # Design tokens CSS, frosted glassmorphism CSS, modular ES JS
├── datasets/
│   ├── acquire_datasets.py        # Public corpus downloader
│   ├── ingest_pipeline.py         # Cleaning, dedup, leakage checks, report generation
│   └── reports/                   # dataset_quality_report.{json,md}, data_manifest.json
├── ml/
│   └── train_and_evaluate.py      # 9-model benchmark, calibration, untouched test & email exp
├── artifacts/
│   ├── legacy/                    # Backups of original v2 spam_model.pkl & vectorizer.pkl
│   ├── models/                    # spamguard_sms_pipeline_v3.joblib & isolated email model
│   └── metadata/                  # Evaluation JSON/MD reports
└── docs/
    └── API.md
```

---

## Author

**Aiyan Iqbal**
- GitHub: [github.com/aiyaniqbal](https://github.com/aiyaniqbal) ([Spam-Guard Repository](https://github.com/aiyaniqbal/Spam-Guard))
- LinkedIn: [linkedin.com/in/aiyan-iqbal-486892343](https://www.linkedin.com/in/aiyan-iqbal-486892343/)
- Email: `aiyaniqbal77@gmail.com`
