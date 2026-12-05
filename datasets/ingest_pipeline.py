"""Dataset ingestion, auditing, deduplication, and quality reporting pipeline.

Processes all raw datasets under datasets/raw/ (plus the workspace's original
dataset/spam.csv for audit comparison) without modifying raw files.
Produces:
- datasets/processed/sms_master.csv
- datasets/processed/sms_train.csv
- datasets/processed/sms_val.csv
- datasets/processed/sms_test.csv
- datasets/processed/sms_augmentation_2025.csv (if Dataset_10191.csv exists)
- datasets/processed/ncsu_phishing_eval.csv
- datasets/processed/email_corpus.csv
- datasets/reports/dataset_quality_report.json
- datasets/reports/dataset_quality_report.md
- datasets/reports/data_manifest.json
"""
from __future__ import annotations

import hashlib
import html
import json
import re
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

BASE_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = BASE_DIR / "datasets" / "raw"
PROCESSED_DIR = BASE_DIR / "datasets" / "processed"
REPORTS_DIR = BASE_DIR / "datasets" / "reports"

URL_RE = re.compile(r"(?:https?://|www\.)\S+|<URL>", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b|<EMAIL_ADDRESS>", re.IGNORECASE)
PHONE_RE = re.compile(r"(?:\+?\d[\d\s\-()]{6,}\d)|<PHONE_NUMBER>", re.IGNORECASE)
NUM_RE = re.compile(r"\b\d+\b|<NUMBER>", re.IGNORECASE)
WS_RE = re.compile(r"\s+")
NON_ALNUM_RE = re.compile(r"[^a-z0-9\s<>]+")


class _HTMLTextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._parts: List[str] = []
        self._skip = False

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        if tag.lower() in {"script", "style"}:
            self._skip = True

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"script", "style"}:
            self._skip = False
        if tag.lower() in {"p", "br", "div", "li", "tr", "h1", "h2", "h3", "h4"}:
            self._parts.append(" ")

    def handle_data(self, data: str) -> None:
        if not self._skip:
            self._parts.append(data)

    def text(self) -> str:
        return WS_RE.sub(" ", " ".join(self._parts)).strip()


def strip_html(raw: str) -> str:
    parser = _HTMLTextExtractor()
    try:
        parser.feed(raw)
        parser.close()
        return parser.text()
    except Exception:
        return WS_RE.sub(" ", re.sub(r"<[^>]+>", " ", raw)).strip()


def normalize_text(text: Any) -> str:
    if text is None or (isinstance(text, float) and np.isnan(text)):
        return ""
    s = str(text)
    s = html.unescape(s)
    s = s.replace("\x00", " ")
    s = WS_RE.sub(" ", s).strip()
    return s


def exact_hash(text: str) -> str:
    return hashlib.sha256(text.strip().lower().encode("utf-8", errors="ignore")).hexdigest()[:16]


def template_fingerprint(text: str) -> str:
    """Create a near-duplicate / masked-template fingerprint for cross-dataset leakage checks."""
    s = text.lower().strip()
    s = URL_RE.sub(" <url> ", s)
    s = EMAIL_RE.sub(" <email> ", s)
    s = PHONE_RE.sub(" <num> ", s)
    s = NUM_RE.sub(" <num> ", s)
    s = NON_ALNUM_RE.sub(" ", s)
    s = WS_RE.sub(" ", s).strip()
    return hashlib.sha256(s.encode("utf-8", errors="ignore")).hexdigest()[:16]


def load_legacy_spam_csv_audit() -> Dict[str, Any]:
    path = BASE_DIR / "dataset" / "spam.csv"
    df = pd.read_csv(path, encoding="latin-1")
    unnamed_non_null = {
        col: int(df[col].notna().sum())
        for col in ("Unnamed: 2", "Unnamed: 3", "Unnamed: 4")
        if col in df.columns
    }
    sub = df[["v1", "v2"]].copy()
    sub.columns = ["original_label", "text"]
    sub["text"] = sub["text"].map(normalize_text)
    sub["label"] = sub["original_label"].astype(str).str.strip().str.lower().map({"ham": 0, "spam": 1})
    return {
        "dataset": "workspace_legacy_spam_csv",
        "path": str(path.relative_to(BASE_DIR)),
        "raw_rows": int(len(df)),
        "label_distribution": sub["original_label"].value_counts(dropna=False).to_dict(),
        "truncated_rows_with_unnamed_cols": unnamed_non_null,
        "exact_duplicates": int(sub["text"].str.lower().duplicated().sum()),
        "near_duplicates": int(sub["text"].map(template_fingerprint).duplicated().sum()),
        "note": "Original workspace CSV preserved untouched. Contains 50 rows truncated across Unnamed: 2/3/4 columns.",
    }


def ingest_table(
    df: pd.DataFrame,
    text_col: str,
    label_col: str,
    label_map: Dict[str, int],
    dataset_name: str,
    channel: str,
    origin_col: Optional[str] = None,
    default_origin: str = "real",
    source_col: Optional[str] = None,
    default_source: Optional[str] = None,
    family_col: Optional[str] = None,
    split_col: Optional[str] = None,
    default_split: str = "unspecified",
) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    raw_count = int(len(df))
    work = pd.DataFrame()
    work["raw_text"] = df[text_col]
    work["text"] = df[text_col].map(normalize_text)
    work["original_label"] = df[label_col].astype(str).str.strip()
    work["label_norm"] = work["original_label"].str.lower()
    work["label"] = work["label_norm"].map(label_map)
    work["channel"] = df[channel] if channel in df.columns else channel
    if origin_col and origin_col in df.columns:
        work["origin"] = df[origin_col].astype(str).str.strip().str.lower().replace({"written": "synthetic"})
    else:
        work["origin"] = default_origin
    work["source"] = df[source_col].astype(str).str.strip() if source_col and source_col in df.columns else (default_source or dataset_name)
    work["family"] = df[family_col].astype(str).str.strip() if family_col and family_col in df.columns else "unspecified"
    work["source_split"] = df[split_col].astype(str).str.strip() if split_col and split_col in df.columns else default_split
    work["dataset"] = dataset_name

    invalid_label_mask = work["label"].isna()
    empty_text_mask = work["text"].str.len() < 2
    discarded_invalid_label = int(invalid_label_mask.sum())
    discarded_empty_text = int((~invalid_label_mask & empty_text_mask).sum())

    usable = work[~invalid_label_mask & ~empty_text_mask].copy()
    usable["label"] = usable["label"].astype(int)
    usable["exact_hash"] = usable["text"].map(exact_hash)
    usable["template_fp"] = usable["text"].map(template_fingerprint)

    exact_dups = int(usable["exact_hash"].duplicated().sum())
    near_dups = int(usable["template_fp"].duplicated().sum())

    # Label conflicts on identical exact_hash
    conflict_groups = usable.groupby("exact_hash")["label"].nunique()
    conflicting_hashes = int((conflict_groups > 1).sum())

    dedup = usable.drop_duplicates(subset=["exact_hash"], keep="first").copy()
    # Remove any conflicting exact_hash entries
    if conflicting_hashes > 0:
        bad_hashes = set(conflict_groups[conflict_groups > 1].index)
        dedup = dedup[~dedup["exact_hash"].isin(bad_hashes)].copy()

    report = {
        "dataset": dataset_name,
        "raw_rows": raw_count,
        "discarded_invalid_label": discarded_invalid_label,
        "discarded_empty_or_too_short": discarded_empty_text,
        "usable_before_dedup": int(len(usable)),
        "exact_duplicates_within_dataset": exact_dups,
        "near_duplicates_within_dataset": near_dups,
        "conflicting_label_hashes_removed": conflicting_hashes,
        "usable_after_exact_dedup": int(len(dedup)),
        "binary_label_distribution": {
            "ham_0": int((dedup["label"] == 0).sum()),
            "spam_or_phishing_1": int((dedup["label"] == 1).sum()),
        },
        "original_label_distribution": usable["original_label"].value_counts().to_dict(),
        "origin_distribution": dedup["origin"].value_counts().to_dict(),
    }
    cols = [
        "text", "label", "original_label", "dataset", "source",
        "channel", "origin", "family", "source_split", "exact_hash", "template_fp",
    ]
    return dedup[cols], report


def load_uci_sms() -> Tuple[pd.DataFrame, Dict[str, Any]]:
    path = RAW_DIR / "uci_sms" / "SMSSpamCollection"
    df = pd.read_csv(path, sep="\t", header=None, names=["label", "text"], quoting=3, encoding="utf-8", on_bad_lines="warn")
    # Fallback standard read if quoting=3 left quotes or lines mismatch
    df_std = pd.read_csv(path, sep="\t", header=None, names=["label", "text"], encoding="utf-8")
    use_df = df_std if len(df_std) >= len(df) else df
    return ingest_table(
        use_df,
        text_col="text",
        label_col="label",
        label_map={"ham": 0, "spam": 1},
        dataset_name="uci_sms",
        channel="sms",
        default_origin="real",
        default_source="uci_sms_collection",
    )


def load_mendeley_mishra_soni() -> Tuple[pd.DataFrame, Dict[str, Any]]:
    path = RAW_DIR / "mendeley_mishra_soni" / "extracted" / "Dataset_5971.csv"
    df = pd.read_csv(path, encoding="utf-8", errors="replace") if False else pd.read_csv(path, encoding="latin-1")
    return ingest_table(
        df,
        text_col="TEXT",
        label_col="LABEL",
        label_map={"ham": 0, "spam": 1, "smishing": 1},
        dataset_name="mendeley_mishra_soni",
        channel="sms",
        default_origin="real",
        default_source="mishra_soni_2022",
    )


def load_scam_shield() -> Tuple[pd.DataFrame, pd.DataFrame, List[Dict[str, Any]]]:
    frames = []
    for split in ("train", "val", "test"):
        df = pd.read_csv(RAW_DIR / "scam_shield_sms" / f"{split}.csv")
        df["split_name"] = split
        frames.append(df)
    all_df = pd.concat(frames, ignore_index=True)

    sms_df = all_df[all_df["channel"] == "sms"].copy()
    email_df = all_df[all_df["channel"] == "email"].copy()
    chat_df = all_df[all_df["channel"] == "chat"].copy()

    sms_clean, sms_rep = ingest_table(
        sms_df,
        text_col="text",
        label_col="label",
        label_map={"safe": 0, "spam": 1, "scam": 1},
        dataset_name="scam_shield_sms",
        channel="sms",
        origin_col="origin",
        source_col="source",
        family_col="family",
        split_col="split_name",
    )
    email_clean, email_rep = ingest_table(
        email_df,
        text_col="text",
        label_col="label",
        label_map={"safe": 0, "spam": 1, "scam": 1},
        dataset_name="scam_shield_email",
        channel="email",
        origin_col="origin",
        source_col="source",
        family_col="family",
        split_col="split_name",
    )
    chat_rep = {
        "dataset": "scam_shield_chat_excluded_from_sms",
        "raw_rows": int(len(chat_df)),
        "note": "Chat-channel synthetic examples kept separate and excluded from SMS-only training.",
    }
    return sms_clean, email_clean, [sms_rep, email_rep, chat_rep]


def load_ncsu_phishing() -> Tuple[pd.DataFrame, Dict[str, Any], Dict[str, Any]]:
    import ast
    from urllib.parse import urlparse

    msg_path = RAW_DIR / "ncsu_sms_phishing" / "sms-phishing-main" / "phishing_messages.csv"
    camp_path = RAW_DIR / "ncsu_sms_phishing" / "sms-phishing-main" / "phishing_campaigns.csv"

    m_df = pd.read_csv(msg_path)
    c_df = pd.read_csv(camp_path)

    # Note: in NCSU's release, phishing_messages.csv['message'] contains sender IDs/numbers,
    # whereas phishing_campaigns.csv['message'] contains the actual phishing SMS campaign texts + URLs.
    def _rehydrate(row: pd.Series) -> str:
        msg = str(row.get("message") or "")
        raw_urls = row.get("urls")
        first_url = ""
        if isinstance(raw_urls, str) and raw_urls.strip().startswith("["):
            try:
                parsed = ast.literal_eval(raw_urls)
                if parsed:
                    first_url = str(parsed[0]).strip()
            except Exception:
                first_url = ""
        if first_url and "#URL" in msg:
            msg = msg.replace("#URL", first_url, 1)
        return msg

    c_df["hydrated_text"] = c_df.apply(_rehydrate, axis=1)
    c_df["label"] = "phishing"

    # Keep English/ASCII-dominant messages (>= 85% ASCII characters) with >= 4 words for English SMS eval
    ascii_ratio = c_df["hydrated_text"].astype(str).map(
        lambda s: (sum(1 for ch in s if ord(ch) < 128) / max(len(s), 1))
    )
    en_df = c_df[ascii_ratio >= 0.90].copy()

    c_clean, c_rep = ingest_table(
        en_df,
        text_col="hydrated_text",
        label_col="label",
        label_map={"phishing": 1},
        dataset_name="ncsu_phishing_campaigns_en",
        channel="sms",
        default_origin="real",
        default_source="ncsu_2024",
        default_split="positive_eval_only",
    )
    c_clean = c_clean[c_clean["text"].str.split().str.len() >= 4].copy()
    c_rep["raw_campaign_rows_all_languages"] = int(len(c_df))
    c_rep["raw_sender_log_rows_phishing_messages"] = int(len(m_df))
    c_rep["usable_after_min_4_words_filter"] = int(len(c_clean))
    c_rep["note"] = (
        "NCSU phishing_messages.csv stores sender IDs; phishing_campaigns.csv holds campaign texts & URLs. "
        "Filtered to >=90% ASCII & >=4 words as positive-only phishing evaluation corpus (never mixed as balanced train data)."
    )

    # Extract top phishing domains & URL schemes for phishing pattern research
    domain_counts: Dict[str, int] = {}
    for raw_u in c_df["urls"].dropna():
        try:
            lst = ast.literal_eval(str(raw_u))
            for u in lst:
                host = urlparse(str(u).strip()).netloc.lower()
                if host:
                    domain_counts[host] = domain_counts.get(host, 0) + 1
        except Exception:
            continue
    top_domains = sorted(domain_counts.items(), key=lambda kv: -kv[1])[:30]

    campaign_stats = {
        "campaigns_total": int(len(c_df)),
        "unique_campaign_messages": int(c_df["message"].nunique()),
        "total_observed_campaign_volume": int(c_df["number of messages"].fillna(0).sum()),
        "sender_log_rows": int(len(m_df)),
        "unique_extracted_domains": len(domain_counts),
        "top_20_phishing_domains": [{"domain": d, "count": cnt} for d, cnt in top_domains[:20]],
    }
    return c_clean, c_rep, campaign_stats


def load_mendeley_balanced_2025() -> Tuple[Optional[pd.DataFrame], Dict[str, Any]]:
    path = RAW_DIR / "mendeley_balanced_2025" / "Dataset_10191.csv"
    if not path.exists() or path.stat().st_size == 0:
        return None, {
            "dataset": "mendeley_balanced_2025",
            "status": "not_available_locally",
            "note": "Dataset_10191.csv was unavailable from Mendeley endpoint during ingestion.",
        }
    df = pd.read_csv(path, encoding="latin-1")
    clean, rep = ingest_table(
        df,
        text_col="TEXT",
        label_col="LABEL",
        label_map={"ham": 0, "spam": 1, "smishing": 1},
        dataset_name="mendeley_balanced_2025",
        channel="sms",
        default_origin="synthetic_or_augmented",
        default_source="munoz_islam_2025",
        default_split="optional_augmentation_only",
    )
    rep["note"] = "Contains LLM/paraphrase-augmented variants derived from Mishra & Soni. Optional augmentation only; never used as independent test evidence."
    return clean, rep


def parse_email_file(path: Path) -> str:
    raw_bytes = path.read_bytes()
    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
        subject = str(msg.get("Subject") or "")
        body_parts: List[str] = []
        if msg.is_multipart():
            for part in msg.walk():
                ctype = part.get_content_type()
                if ctype == "text/plain":
                    try:
                        body_parts.append(part.get_content())
                    except Exception:
                        pass
                elif ctype == "text/html" and not body_parts:
                    try:
                        body_parts.append(strip_html(str(part.get_content())))
                    except Exception:
                        pass
        else:
            ctype = msg.get_content_type()
            try:
                content = str(msg.get_content())
                body_parts.append(strip_html(content) if ctype == "text/html" else content)
            except Exception:
                pass
        combined = normalize_text(f"{subject} {' '.join(body_parts)}")
        if len(combined) >= 10:
            return combined
    except Exception:
        pass
    txt = raw_bytes.decode("latin-1", errors="replace")
    parts = txt.split("\n\n", 1)
    body = parts[1] if len(parts) > 1 else txt
    return normalize_text(strip_html(body))


def load_spamassassin_emails() -> Tuple[pd.DataFrame, Dict[str, Any]]:
    root = RAW_DIR / "spamassassin" / "extracted"
    rows = []
    raw_files = 0
    for folder, label, orig_lbl in [("easy_ham", 0, "easy_ham"), ("hard_ham", 0, "hard_ham"), ("spam", 1, "spam")]:
        fdir = root / folder
        if not fdir.exists():
            continue
        for fpath in sorted(fdir.iterdir()):
            if not fpath.is_file() or fpath.name == "cmds":
                continue
            raw_files += 1
            text = parse_email_file(fpath)
            rows.append({
                "text": text[:6000],
                "label": orig_lbl,
                "family": folder,
            })
    df = pd.DataFrame(rows)
    clean, rep = ingest_table(
        df,
        text_col="text",
        label_col="label",
        label_map={"easy_ham": 0, "hard_ham": 0, "spam": 1},
        dataset_name="spamassassin_public_corpus",
        channel="email",
        default_origin="real",
        default_source="spamassassin_2003",
        family_col="family",
    )
    rep["raw_email_files_excluding_cmds"] = raw_files
    rep["note"] = "Email corpus kept strictly separate from SMS datasets for channel-specific email evaluation."
    return clean, rep


def build_leak_free_sms_splits(
    uci: pd.DataFrame,
    mishra: pd.DataFrame,
    scam_shield_sms: pd.DataFrame,
    balanced_2025: Optional[pd.DataFrame],
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, Dict[str, Any]]:
    """Build strictly leak-free SMS train, validation, and test datasets.

    Guarantees:
    1. Scam-Shield `val` and `test` splits (real SMS only) stay untouched in val/test.
    2. Any UCI or Mishra-Soni message whose template_fp matches Scam-Shield val/test is
       removed from training so no template or source message leaks into eval.
    3. UCI and Mishra-Soni are checked for mutual overlap; unique remaining UCI +
       Mishra-Soni rows are split by template_fp group into benchmark test folds and train.
    """
    ss_val = scam_shield_sms[scam_shield_sms["source_split"] == "val"].copy()
    ss_test = scam_shield_sms[scam_shield_sms["source_split"] == "test"].copy()
    ss_train = scam_shield_sms[scam_shield_sms["source_split"] == "train"].copy()

    # Held-out fingerprints from Scam-Shield real val/test
    protected_fps = set(ss_val["template_fp"]) | set(ss_test["template_fp"])
    protected_hashes = set(ss_val["exact_hash"]) | set(ss_test["exact_hash"])

    # Clean UCI: remove anything matching ss_val/ss_test
    uci_leaks = uci["template_fp"].isin(protected_fps) | uci["exact_hash"].isin(protected_hashes)
    uci_clean = uci[~uci_leaks].copy()

    # Split UCI clean by template_fp (80% train, 10% val, 10% test)
    gss1 = GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=42)
    tr_idx, tmp_idx = next(gss1.split(uci_clean, uci_clean["label"], groups=uci_clean["template_fp"]))
    uci_tr = uci_clean.iloc[tr_idx].copy()
    uci_tmp = uci_clean.iloc[tmp_idx].copy()

    gss2 = GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=42)
    val_idx, tst_idx = next(gss2.split(uci_tmp, uci_tmp["label"], groups=uci_tmp["template_fp"]))
    uci_val = uci_tmp.iloc[val_idx].copy()
    uci_test = uci_tmp.iloc[tst_idx].copy()

    # Update protected fingerprints with uci_val and uci_test
    eval_fps = protected_fps | set(uci_val["template_fp"]) | set(uci_test["template_fp"])

    # Mishra-Soni: deduplicate against UCI & Scam-Shield eval, and split remaining into train/val/test
    mishra_overlap_with_uci = int(mishra["template_fp"].isin(set(uci["template_fp"])).sum())
    mishra_unique = mishra[~mishra["template_fp"].isin(set(uci_clean["template_fp"]) | eval_fps)].copy()

    # Also remove any mishra_unique rows already in ss_train to prevent double-weighting
    mishra_unique_no_ss = mishra_unique[~mishra_unique["template_fp"].isin(set(ss_train["template_fp"]))].copy()
    if len(mishra_unique_no_ss) >= 50:
        gss_m = GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=42)
        m_tr_i, m_te_i = next(gss_m.split(mishra_unique_no_ss, mishra_unique_no_ss["label"], groups=mishra_unique_no_ss["template_fp"]))
        mishra_tr = mishra_unique_no_ss.iloc[m_tr_i].copy()
        mishra_test = mishra_unique_no_ss.iloc[m_te_i].copy()
    else:
        mishra_tr = mishra_unique_no_ss.copy()
        mishra_test = mishra_unique_no_ss.iloc[0:0].copy()

    eval_fps = eval_fps | set(mishra_test["template_fp"])

    # Ensure ss_train doesn't collide with any uci_val/uci_test/mishra_test
    ss_train_clean = ss_train[~ss_train["template_fp"].isin(eval_fps)].copy()

    # Combine train (keeping exact origin & source provenance!)
    train_df = pd.concat([uci_tr, mishra_tr, ss_train_clean], ignore_index=True)
    # Deduplicate exact_hash in train while preserving first (uci -> mishra -> ss_train)
    train_df = train_df.drop_duplicates(subset=["exact_hash"], keep="first").reset_index(drop=True)

    val_df = pd.concat([uci_val, ss_val], ignore_index=True).drop_duplicates(subset=["exact_hash"], keep="first").reset_index(drop=True)
    test_df = pd.concat([uci_test, mishra_test, ss_test], ignore_index=True).drop_duplicates(subset=["exact_hash"], keep="first").reset_index(drop=True)

    # Verify zero template_fp or exact_hash overlap between train and val/test
    train_hashes = set(train_df["exact_hash"])
    train_fps = set(train_df["template_fp"])
    val_df = val_df[~val_df["exact_hash"].isin(train_hashes) & ~val_df["template_fp"].isin(train_fps)].reset_index(drop=True)
    test_df = test_df[~test_df["exact_hash"].isin(train_hashes) & ~test_df["template_fp"].isin(train_fps)].reset_index(drop=True)

    # Check Balanced 2025 overlap with Mishra & Soni
    aug_stats: Dict[str, Any] = {}
    if balanced_2025 is not None:
        overlap_mishra = int(balanced_2025["template_fp"].isin(set(mishra["template_fp"])).sum())
        overlap_eval = int(balanced_2025["template_fp"].isin(set(val_df["template_fp"]) | set(test_df["template_fp"])).sum())
        aug_clean = balanced_2025[
            ~balanced_2025["template_fp"].isin(set(val_df["template_fp"]) | set(test_df["template_fp"]))
        ].copy()
        aug_clean.to_csv(PROCESSED_DIR / "sms_augmentation_2025.csv", index=False)
        aug_stats = {
            "total_usable": int(len(balanced_2025)),
            "template_overlap_with_mishra_soni": overlap_mishra,
            "removed_due_to_eval_overlap": overlap_eval,
            "retained_optional_augmentation_rows": int(len(aug_clean)),
        }

    split_stats = {
        "uci_rows_removed_for_scam_shield_eval_leak_prevention": int(uci_leaks.sum()),
        "mishra_soni_template_overlap_with_uci": mishra_overlap_with_uci,
        "train": {
            "total": int(len(train_df)),
            "labels": {str(k): int(v) for k, v in train_df["label"].value_counts().to_dict().items()},
            "by_dataset": train_df["dataset"].value_counts().to_dict(),
            "by_origin": train_df["origin"].value_counts().to_dict(),
        },
        "val": {
            "total": int(len(val_df)),
            "labels": {str(k): int(v) for k, v in val_df["label"].value_counts().to_dict().items()},
            "by_dataset": val_df["dataset"].value_counts().to_dict(),
            "by_origin": val_df["origin"].value_counts().to_dict(),
        },
        "test": {
            "total": int(len(test_df)),
            "labels": {str(k): int(v) for k, v in test_df["label"].value_counts().to_dict().items()},
            "by_dataset": test_df["dataset"].value_counts().to_dict(),
            "by_origin": test_df["origin"].value_counts().to_dict(),
        },
        "zero_hash_leakage_verified": len(set(train_df["exact_hash"]) & (set(val_df["exact_hash"]) | set(test_df["exact_hash"]))) == 0,
        "zero_template_leakage_verified": len(set(train_df["template_fp"]) & (set(val_df["template_fp"]) | set(test_df["template_fp"]))) == 0,
        "balanced_2025_augmentation": aug_stats,
    }
    return train_df, val_df, test_df, split_stats


def main() -> None:
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    legacy_audit = load_legacy_spam_csv_audit()
    uci_df, uci_rep = load_uci_sms()
    mishra_df, mishra_rep = load_mendeley_mishra_soni()
    ss_sms_df, ss_email_df, ss_reps = load_scam_shield()
    ncsu_df, ncsu_rep, ncsu_campaigns = load_ncsu_phishing()
    bal_df, bal_rep = load_mendeley_balanced_2025()
    sa_email_df, sa_rep = load_spamassassin_emails()

    train_df, val_df, test_df, split_stats = build_leak_free_sms_splits(
        uci_df, mishra_df, ss_sms_df, bal_df
    )

    train_df.to_csv(PROCESSED_DIR / "sms_train.csv", index=False)
    val_df.to_csv(PROCESSED_DIR / "sms_val.csv", index=False)
    test_df.to_csv(PROCESSED_DIR / "sms_test.csv", index=False)
    ncsu_df.to_csv(PROCESSED_DIR / "ncsu_phishing_eval.csv", index=False)

    # Separate email corpus combining SpamAssassin + Scam-Shield email channel
    email_corpus = pd.concat([sa_email_df, ss_email_df], ignore_index=True)
    email_corpus.to_csv(PROCESSED_DIR / "email_corpus.csv", index=False)

    quality_report = {
        "legacy_audit": legacy_audit,
        "missing_workspace_files_note": (
            "GCT_phase1_100k.csv, gct_filtered.csv, and filter_dataset.py referenced in the prompt "
            "were not present in the workspace repository, so GCT schema/55.3% claims could not be directly inspected."
        ),
        "datasets": [
            uci_rep,
            mishra_rep,
            *ss_reps,
            ncsu_rep,
            bal_rep,
            sa_rep,
        ],
        "ncsu_campaign_summary": ncsu_campaigns,
        "sms_leak_free_splits": split_stats,
        "email_experiment_corpus": {
            "total_rows": int(len(email_corpus)),
            "by_dataset": email_corpus["dataset"].value_counts().to_dict(),
            "labels": {str(k): int(v) for k, v in email_corpus["label"].value_counts().to_dict().items()},
        },
    }
    (REPORTS_DIR / "dataset_quality_report.json").write_text(
        json.dumps(quality_report, indent=2), encoding="utf-8"
    )

    manifest = {
        "datasets": [
            {
                "id": "uci_sms",
                "name": "UCI SMS Spam Collection v.1",
                "channel": "sms",
                "license": "CC BY 4.0",
                "source_url": "https://archive.ics.uci.edu/dataset/228/sms",
                "role": "Benchmark SMS corpus (train + val + test)",
                "raw_rows": uci_rep["raw_rows"],
                "usable_rows": uci_rep["usable_after_exact_dedup"],
                "ham_count": uci_rep["binary_label_distribution"]["ham_0"],
                "spam_count": uci_rep["binary_label_distribution"]["spam_or_phishing_1"],
                "limitations": "2011/2012 UK & Singapore corpus; lacks modern HTTPS smishing, UPI, KYC, and delivery scams.",
            },
            {
                "id": "mendeley_mishra_soni",
                "name": "SMS Phishing Dataset (Mishra & Soni, 2022)",
                "channel": "sms",
                "license": "CC BY 4.0",
                "source_url": "https://data.mendeley.com/datasets/f45bkkt8pr/1",
                "role": "SMS ham/spam/smishing benchmark (overlaps heavily with UCI; deduplicated)",
                "raw_rows": mishra_rep["raw_rows"],
                "usable_rows": mishra_rep["usable_after_exact_dedup"],
                "ham_count": mishra_rep["binary_label_distribution"]["ham_0"],
                "spam_count": mishra_rep["binary_label_distribution"]["spam_or_phishing_1"],
                "limitations": "Reuses ~4.8k UCI messages plus ~638 smishing examples; casing variants in LABEL column.",
            },
            {
                "id": "scam_shield_sms",
                "name": "Scam-Shield SMS (SMS channel filtered)",
                "channel": "sms",
                "license": "CC BY 4.0 (mixed upstream sources)",
                "source_url": "https://huggingface.co/datasets/rasheq/scam-shield-sms",
                "role": "Modern multi-origin SMS dataset; val/test are strictly real messages; train includes real + translated + synthetic",
                "raw_rows": ss_reps[0]["raw_rows"],
                "usable_rows": ss_reps[0]["usable_after_exact_dedup"],
                "ham_count": ss_reps[0]["binary_label_distribution"]["ham_0"],
                "spam_count": ss_reps[0]["binary_label_distribution"]["spam_or_phishing_1"],
                "limitations": "Masks phone/long numbers as <PHONE_NUMBER>/<NUMBER> and ~30% of URLs as <URL>; chat & email channels excluded from SMS model.",
            },
            {
                "id": "ncsu_sms_phishing",
                "name": "NCSU SMS Phishing Dataset (Nahapetyan et al., 2024)",
                "channel": "sms",
                "license": "Research release (see LICENSE in repository)",
                "source_url": "https://github.com/wspr-ncsu/sms-phishing",
                "role": "Positive-only phishing recall & campaign URL pattern analysis (never used as balanced train set)",
                "raw_rows": ncsu_rep["raw_rows"],
                "usable_rows": ncsu_rep.get("usable_after_min_4_words_filter", ncsu_rep["usable_after_exact_dedup"]),
                "ham_count": 0,
                "spam_count": ncsu_rep.get("usable_after_min_4_words_filter", ncsu_rep["usable_after_exact_dedup"]),
                "limitations": "Positive-only phishing corpus with gateway campaign duplicates (68,029 rows -> 4,138 unique texts).",
            },
            {
                "id": "mendeley_balanced_2025",
                "name": "Balanced Spam and Smishing Dataset 2025 (Munoz & Islam)",
                "channel": "sms",
                "license": "CC BY 4.0",
                "source_url": "https://data.mendeley.com/datasets/vmg875v4xs/1",
                "role": "Optional synthetic/paraphrased augmentation only; never used as independent test evidence",
                "raw_rows": bal_rep.get("raw_rows", 0),
                "usable_rows": bal_rep.get("usable_after_exact_dedup", 0),
                "ham_count": bal_rep.get("binary_label_distribution", {}).get("ham_0", 0),
                "spam_count": bal_rep.get("binary_label_distribution", {}).get("spam_or_phishing_1", 0),
                "limitations": "Derived from Mishra & Soni via LLM/synonym paraphrasing to balance classes.",
            },
            {
                "id": "spamassassin_email",
                "name": "SpamAssassin Public Mail Corpus",
                "channel": "email",
                "license": "Public research corpus (copyright remains with original authors)",
                "source_url": "https://spamassassin.apache.org/old/publiccorpus/readme.html",
                "role": "Separate email-channel classification experiment (excluded from SMS classifier)",
                "raw_rows": sa_rep["raw_rows"],
                "usable_rows": sa_rep["usable_after_exact_dedup"],
                "ham_count": sa_rep["binary_label_distribution"]["ham_0"],
                "spam_count": sa_rep["binary_label_distribution"]["spam_or_phishing_1"],
                "limitations": "2002-2003 email corpus with mailing-list headers; kept isolated from SMS model.",
            },
        ],
        "splits": split_stats,
    }
    (REPORTS_DIR / "data_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    # Markdown quality report
    md_lines = [
        "# SpamGuard Dataset Quality Report",
        "",
        "## Workspace Legacy Audit (`dataset/spam.csv`)",
        f"- Raw rows: **{legacy_audit['raw_rows']}**",
        f"- Label distribution: `{legacy_audit['label_distribution']}`",
        f"- Rows with truncated fields across Unnamed columns: `{legacy_audit['truncated_rows_with_unnamed_cols']}`",
        f"- Exact duplicates: **{legacy_audit['exact_duplicates']}**",
        "",
        "## External & Benchmark Datasets",
        "",
        "| Dataset | Raw Rows | Invalid Label | Empty/Short | Exact Dupes | Usable (Dedup) | Ham (0) | Spam/Smishing (1) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in quality_report["datasets"]:
        if "usable_after_exact_dedup" not in r:
            md_lines.append(f"| {r['dataset']} | {r.get('raw_rows', 0)} | - | - | - | - | - | - |")
            continue
        bd = r["binary_label_distribution"]
        md_lines.append(
            f"| {r['dataset']} | {r['raw_rows']} | {r['discarded_invalid_label']} | "
            f"{r['discarded_empty_or_too_short']} | {r['exact_duplicates_within_dataset']} | "
            f"{r['usable_after_exact_dedup']} | {bd['ham_0']} | {bd['spam_or_phishing_1']} |"
        )
    md_lines.extend([
        "",
        "## Leak-Free SMS Split Summary",
        f"- Training rows: **{split_stats['train']['total']}** (`{split_stats['train']['labels']}`)",
        f"- Validation rows: **{split_stats['val']['total']}** (`{split_stats['val']['labels']}`)",
        f"- Untouched Test rows: **{split_stats['test']['total']}** (`{split_stats['test']['labels']}`)",
        f"- Zero exact-hash leakage: `{split_stats['zero_hash_leakage_verified']}`",
        f"- Zero template-fingerprint leakage: `{split_stats['zero_template_leakage_verified']}`",
        "",
        "## Notes & Missing Workspace Files",
        f"- {quality_report['missing_workspace_files_note']}",
    ])
    (REPORTS_DIR / "dataset_quality_report.md").write_text("\n".join(md_lines), encoding="utf-8")
    print("Ingestion complete. Summary written to datasets/reports/.")
    print(json.dumps(split_stats, indent=2))


if __name__ == "__main__":
    main()
