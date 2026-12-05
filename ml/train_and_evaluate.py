"""SpamGuard ML experimentation, calibration, hybrid evaluation, and training script.

Trains and compares multiple Scikit-learn pipelines strictly on leak-free
datasets/processed/sms_train.csv, selects & calibrates on sms_val.csv, compares
ML-only vs Hybrid (ML + Rule Engine) on both validation and a 14-category
scenario suite, performs one untouched evaluation on sms_test.csv and unseen
NCSU phishing campaigns, and runs a separate email-channel experiment.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import FunctionTransformer
from sklearn.svm import LinearSVC

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from backend.app.ml.preprocessing import transform_char_batch, transform_word_batch
from backend.app.ml.rules import analyze_rules

PROCESSED_DIR = BASE_DIR / "datasets" / "processed"
MODELS_DIR = BASE_DIR / "artifacts" / "models"
META_DIR = BASE_DIR / "artifacts" / "metadata"

MODEL_VERSION = "spamguard-sms-v3.0.0"
EMAIL_MODEL_VERSION = "spamguard-email-exp-v1.0.0"


def build_word_features() -> Pipeline:
    return Pipeline([
        ("norm", FunctionTransformer(transform_word_batch, validate=False)),
        ("tfidf", TfidfVectorizer(
            max_features=25000,
            ngram_range=(1, 2),
            min_df=2,
            max_df=0.95,
            sublinear_tf=True,
        )),
    ])


def build_word_char_features() -> FeatureUnion:
    return FeatureUnion([
        ("word", Pipeline([
            ("norm", FunctionTransformer(transform_word_batch, validate=False)),
            ("tfidf", TfidfVectorizer(
                max_features=25000,
                ngram_range=(1, 2),
                min_df=2,
                max_df=0.95,
                sublinear_tf=True,
            )),
        ])),
        ("char", Pipeline([
            ("norm", FunctionTransformer(transform_char_batch, validate=False)),
            ("tfidf", TfidfVectorizer(
                analyzer="char_wb",
                ngram_range=(3, 5),
                max_features=30000,
                min_df=3,
                sublinear_tf=True,
            )),
        ])),
    ])


def compute_metrics(y_true: np.ndarray, probs: np.ndarray, threshold: float = 0.5) -> Dict[str, Any]:
    preds = (probs >= threshold).astype(int)
    cm = confusion_matrix(y_true, preds, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    return {
        "n": int(len(y_true)),
        "accuracy": round(float(accuracy_score(y_true, preds)), 4),
        "precision_macro": round(float(precision_score(y_true, preds, average="macro", zero_division=0)), 4),
        "recall_macro": round(float(recall_score(y_true, preds, average="macro", zero_division=0)), 4),
        "f1_macro": round(float(f1_score(y_true, preds, average="macro", zero_division=0)), 4),
        "spam_precision": round(float(precision_score(y_true, preds, pos_label=1, zero_division=0)), 4),
        "spam_recall": round(float(recall_score(y_true, preds, pos_label=1, zero_division=0)), 4),
        "spam_f1": round(float(f1_score(y_true, preds, pos_label=1, zero_division=0)), 4),
        "ham_precision": round(float(precision_score(y_true, preds, pos_label=0, zero_division=0)), 4),
        "ham_recall": round(float(recall_score(y_true, preds, pos_label=0, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, probs)), 4) if len(np.unique(y_true)) > 1 else None,
        "pr_auc": round(float(average_precision_score(y_true, probs)), 4) if len(np.unique(y_true)) > 1 else None,
        "brier_score": round(float(brier_score_loss(y_true, probs)), 4),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
    }


def hybrid_score(ml_prob: float, rule_info: Dict[str, Any], w_rule: float) -> float:
    """Asymmetric hybrid calibration combining calibrated ML probability with rule safeguards.

    Unlike a naive convex average (which pulls down legitimate ML spam detections
    whenever no regex matches), `w_rule == 0` is ML-only and `w_rule > 0` applies:
    - Risk escalation when multiple significant phishing/scam rules fire.
    - Benign-context dampening only when explicit safe advisory/receipt format matches
      and zero risk indicators fired.
    """
    if w_rule <= 0.0:
        return ml_prob

    r_score = float(rule_info["rule_score"])
    benign = len(rule_info.get("benign_signals") or []) > 0
    sig_hits = int(rule_info.get("significant_signal_count") or 0)
    ind_count = len(rule_info.get("indicators") or [])

    final_prob = ml_prob

    # Escalate when >=2 strong threat signals fire together (or high rule risk)
    if sig_hits >= 2 and r_score >= 0.55:
        final_prob = max(final_prob, (1.0 - w_rule) * ml_prob + w_rule * r_score)
    elif sig_hits == 1 and r_score >= 0.30 and 0.35 <= ml_prob <= 0.65:
        final_prob = min(1.0, ml_prob + 0.35 * w_rule * r_score)

    # Dampen borderline alerts when strict benign advisory/receipt pattern fires with zero risk indicators
    if benign and ind_count == 0:
        final_prob = min(final_prob, ml_prob * 0.58)

    return max(0.0, min(1.0, final_prob))


def evaluate_per_source(df: pd.DataFrame, probs: np.ndarray) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for src, grp in df.groupby("dataset"):
        idx = grp.index.to_numpy()
        out[str(src)] = compute_metrics(grp["label"].to_numpy(), probs[idx])
    return out


def scenario_suite() -> List[Tuple[str, str, int]]:
    """14 realistic scenarios covering modern smishing, scams, and benign alerts."""
    return [
        ("Promotional spam", "EXCLUSIVE DEAL! Get 80% off luxury watches today only. Shop now at www.deals-luxury.top before stock ends!", 1),
        ("OTP scam", "URGENT! Your bank account is blocked. Verify OTP 847291 immediately to avoid suspension. Click http://bit.ly/bank-kyc", 1),
        ("UPI scam", "Dear customer your UPI ID will be suspended in 2 hours. Approve Rs 1 collect request at http://192.168.1.5/upi to keep active.", 1),
        ("KYC scam", "HDFC Alert: Your PAN KYC has expired and netbanking is restricted. Update immediately at http://hdfc-kyc-update.xyz", 1),
        ("Fake bank alert", "Warning: Unauthorized login detected on your SBI account. Confirm password & PIN at https://sbi-verify-portal.top now.", 1),
        ("Delivery phishing", "USPS: Your package cannot be delivered due to unpaid $2.99 shipping fee. Reschedule at https://usps-redeliver.top", 1),
        ("Fake job offer", "Part time job! Earn Rs 5000 daily liking YouTube videos from home. WhatsApp 9876543210 now to start.", 1),
        ("Prize message", "Congratulations! Your mobile number won 1 crore jackpot from 1XBET. Claim and withdraw reward now at http://bit.ly/win-prize", 1),
        ("Normal conversation", "Hey, are we still meeting at the bank between 2 and 4 pm? Wonderful weather today!", 0),
        ("Legitimate OTP message", "Your HDFC Bank OTP for transaction of Rs 1,250 is 492817. Do not share it with anyone. Valid for 5 minutes.", 0),
        ("Real transaction alert", "Rs.500.00 debited from A/C XX1234 on 05-Dec-26 via UPI Ref 612345678901. Not you? Call 1800123456.", 0),
        ("Short ambiguous message", "Please check the link and call me when free.", 0),
        ("Legit message with URL", "Here are the lecture slides for tomorrow's NLP seminar: https://university.edu/slides/week5.pdf", 0),
        ("Punctuation-heavy benign", "Wait... what?!?! You got tickets for Friday?! Awesome!! See you at 7pm!!!", 0),
    ]


def tune_uncertainty_band(y_val: np.ndarray, probs: np.ndarray) -> Dict[str, Any]:
    """Select an objective validation-calibrated uncertainty band [low_t, high_t]."""
    candidates = [
        (0.35, 0.65),
        (0.38, 0.62),
        (0.40, 0.60),
        (0.42, 0.58),
    ]
    best = None
    for lo, hi in candidates:
        decided = (probs <= lo) | (probs >= hi)
        coverage = float(decided.mean())
        acc_decided = float(accuracy_score(y_val[decided], (probs[decided] >= 0.5).astype(int))) if decided.any() else 0.0
        uncertain_frac = 1.0 - coverage
        # Balance: high decided accuracy while keeping uncertain rate modest (<12%)
        score = acc_decided - 0.15 * max(0.0, uncertain_frac - 0.08)
        entry = {
            "low_threshold": lo,
            "high_threshold": hi,
            "decided_coverage": round(coverage, 4),
            "uncertain_rate": round(uncertain_frac, 4),
            "decided_accuracy": round(acc_decided, 4),
            "selection_score": round(score, 4),
        }
        if best is None or entry["selection_score"] > best["selection_score"]:
            best = entry
    return best


def run_email_experiment() -> Dict[str, Any]:
    """Separate email-channel experiment (SpamAssassin + Scam-Shield email)."""
    email_df = pd.read_csv(PROCESSED_DIR / "email_corpus.csv")
    gss = GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=42)
    tr_i, te_i = next(gss.split(email_df, email_df["label"], groups=email_df["template_fp"]))
    tr_df = email_df.iloc[tr_i].reset_index(drop=True)
    te_df = email_df.iloc[te_i].reset_index(drop=True)

    pipe = Pipeline([
        ("features", build_word_char_features()),
        ("clf", LogisticRegression(max_iter=2000, C=2.0, class_weight="balanced")),
    ])
    pipe.fit(tr_df["text"].tolist(), tr_df["label"].to_numpy())
    probs = pipe.predict_proba(te_df["text"].tolist())[:, 1]
    overall = compute_metrics(te_df["label"].to_numpy(), probs)
    per_ds = evaluate_per_source(te_df, probs)

    joblib.dump(pipe, MODELS_DIR / "spamguard_email_pipeline_v1.joblib")
    return {
        "model_version": EMAIL_MODEL_VERSION,
        "train_rows": int(len(tr_df)),
        "test_rows": int(len(te_df)),
        "overall_test_metrics": overall,
        "per_dataset_test_metrics": per_ds,
    }


def main() -> None:
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    META_DIR.mkdir(parents=True, exist_ok=True)

    train_df = pd.read_csv(PROCESSED_DIR / "sms_train.csv")
    val_df = pd.read_csv(PROCESSED_DIR / "sms_val.csv")
    test_df = pd.read_csv(PROCESSED_DIR / "sms_test.csv")
    ncsu_df = pd.read_csv(PROCESSED_DIR / "ncsu_phishing_eval.csv")
    aug_path = PROCESSED_DIR / "sms_augmentation_2025.csv"
    aug_df = pd.read_csv(aug_path) if aug_path.exists() else None

    X_val = val_df["text"].tolist()
    y_val = val_df["label"].to_numpy()
    X_test = test_df["text"].tolist()
    y_test = test_df["label"].to_numpy()

    real_plus_safe_df = train_df[(train_df["origin"] == "real") | (train_df["source"] == "synthetic_safe")].reset_index(drop=True)
    real_plus_safe_weights = np.where(real_plus_safe_df["origin"] == "real", 1.0, 0.35)

    experiments: Dict[str, Tuple[Pipeline, pd.DataFrame, Optional[np.ndarray]]] = {
        "multinomial_nb_word": (
            Pipeline([
                ("features", build_word_features()),
                ("clf", MultinomialNB(alpha=0.5)),
            ]),
            train_df,
            None,
        ),
        "logreg_word": (
            Pipeline([
                ("features", build_word_features()),
                ("clf", LogisticRegression(max_iter=2000, C=2.0, class_weight="balanced")),
            ]),
            train_df,
            None,
        ),
        "logreg_word_char": (
            Pipeline([
                ("features", build_word_char_features()),
                ("clf", LogisticRegression(max_iter=2500, C=2.0, class_weight="balanced")),
            ]),
            train_df,
            None,
        ),
        "linear_svc_word_char_calibrated": (
            Pipeline([
                ("features", build_word_char_features()),
                ("clf", CalibratedClassifierCV(
                    LinearSVC(C=1.0, class_weight="balanced", random_state=42),
                    cv=3,
                    method="sigmoid",
                )),
            ]),
            train_df,
            None,
        ),
        "logreg_word_char_real_only": (
            Pipeline([
                ("features", build_word_char_features()),
                ("clf", LogisticRegression(max_iter=2500, C=2.0)),
            ]),
            train_df[train_df["origin"] == "real"].reset_index(drop=True),
            None,
        ),
        "logreg_word_char_real_plus_service_ham": (
            Pipeline([
                ("features", build_word_char_features()),
                ("clf", LogisticRegression(max_iter=2500, C=2.0)),
            ]),
            real_plus_safe_df,
            real_plus_safe_weights,
        ),
        "logreg_word_char_weighted_all": (
            Pipeline([
                ("features", build_word_char_features()),
                ("clf", LogisticRegression(max_iter=2500, C=2.0)),
            ]),
            train_df,
            np.where(train_df["origin"] == "real", 1.0, 0.30),
        ),
        "linear_svc_word_char_real_only": (
            Pipeline([
                ("features", build_word_char_features()),
                ("clf", CalibratedClassifierCV(
                    LinearSVC(C=1.0, random_state=42),
                    cv=3,
                    method="sigmoid",
                )),
            ]),
            train_df[train_df["origin"] == "real"].reset_index(drop=True),
            None,
        ),
    }

    if aug_df is not None and len(aug_df) > 0:
        aug_combined = pd.concat([train_df, aug_df], ignore_index=True).drop_duplicates(subset=["exact_hash"]).reset_index(drop=True)
        experiments["logreg_word_char_plus_aug2025"] = (
            Pipeline([
                ("features", build_word_char_features()),
                ("clf", LogisticRegression(max_iter=2500, C=2.0, class_weight="balanced")),
            ]),
            aug_combined,
            None,
        )

    comparison_results: Dict[str, Any] = {}
    fitted_pipelines: Dict[str, Pipeline] = {}
    val_probs_map: Dict[str, np.ndarray] = {}

    for name, (pipe, tr_subset, sample_weights) in experiments.items():
        print(f"[+] Training {name} on {len(tr_subset)} rows...")
        if sample_weights is not None:
            pipe.fit(tr_subset["text"].tolist(), tr_subset["label"].to_numpy(), clf__sample_weight=sample_weights)
        else:
            pipe.fit(tr_subset["text"].tolist(), tr_subset["label"].to_numpy())
        probs_val = pipe.predict_proba(X_val)[:, 1]
        val_metrics = compute_metrics(y_val, probs_val)
        per_source_val = evaluate_per_source(val_df, probs_val)
        comparison_results[name] = {
            "train_rows": int(len(tr_subset)),
            "val_metrics": val_metrics,
            "val_per_source": per_source_val,
        }
        fitted_pipelines[name] = pipe
        val_probs_map[name] = probs_val
        print(f"    val acc={val_metrics['accuracy']:.4f} f1={val_metrics['f1_macro']:.4f} spam_rec={val_metrics['spam_recall']:.4f} roc_auc={val_metrics['roc_auc']:.4f} brier={val_metrics['brier_score']:.4f}")

    # Select best SMS model balancing validation performance and modern service-SMS generalization
    # Prefer real_plus_service_ham if within 0.006 of top val F1 (bridges 2012 ham gap for OTP/delivery/bank alerts)
    core_candidates = [k for k in comparison_results if k != "logreg_word_char_plus_aug2025"]
    best_name = max(
        core_candidates,
        key=lambda k: (
            comparison_results[k]["val_metrics"]["f1_macro"],
            comparison_results[k]["val_metrics"]["spam_recall"],
        ),
    )
    weighted_key = "logreg_word_char_real_plus_service_ham"
    if weighted_key in comparison_results:
        if comparison_results[weighted_key]["val_metrics"]["f1_macro"] >= comparison_results[best_name]["val_metrics"]["f1_macro"] - 0.006:
            best_name = weighted_key

    _, best_tr_df, _ = experiments[best_name]
    best_pipe = fitted_pipelines[best_name]
    best_val_probs = val_probs_map[best_name]
    print(f"\n[*] Selected best model on validation: {best_name} (trained on {len(best_tr_df)} rows)")

    # Compare ML-only vs Hybrid across rule weights on sms_val AND 14-scenario suite
    val_rules = [analyze_rules(t) for t in X_val]
    suite = scenario_suite()
    suite_texts = [t for _, t, _ in suite]
    suite_labels = np.array([y for _, _, y in suite])
    suite_ml_probs = best_pipe.predict_proba(suite_texts)[:, 1]
    suite_rules = [analyze_rules(t) for t in suite_texts]

    hybrid_comparison: Dict[str, Any] = {}
    for w in (0.0, 0.15, 0.25, 0.35):
        v_probs = np.array([hybrid_score(float(p), r, w) for p, r in zip(best_val_probs, val_rules)])
        s_probs = np.array([hybrid_score(float(p), r, w) for p, r in zip(suite_ml_probs, suite_rules)])
        hybrid_comparison[f"w_rule_{w:.2f}"] = {
            "val_metrics": compute_metrics(y_val, v_probs),
            "scenario_suite_metrics": compute_metrics(suite_labels, s_probs),
        }
        print(
            f"    Hybrid w_rule={w:.2f} | val_acc={hybrid_comparison[f'w_rule_{w:.2f}']['val_metrics']['accuracy']:.4f} "
            f"val_f1={hybrid_comparison[f'w_rule_{w:.2f}']['val_metrics']['f1_macro']:.4f} "
            f"| suite_acc={hybrid_comparison[f'w_rule_{w:.2f}']['scenario_suite_metrics']['accuracy']:.4f} "
            f"suite_spam_rec={hybrid_comparison[f'w_rule_{w:.2f}']['scenario_suite_metrics']['spam_recall']:.4f}"
        )

    # Choose best hybrid weight: prefer active asymmetric safeguard (w_rule > 0) when validation F1 stays within 0.001 of ML-only
    ml_val_f1 = hybrid_comparison["w_rule_0.00"]["val_metrics"]["f1_macro"]
    eligible_w = [
        k for k in hybrid_comparison
        if hybrid_comparison[k]["val_metrics"]["f1_macro"] >= ml_val_f1 - 0.001
    ]
    non_zero = [k for k in eligible_w if k != "w_rule_0.00"]
    if non_zero:
        best_w_key = max(
            non_zero,
            key=lambda k: (
                hybrid_comparison[k]["scenario_suite_metrics"]["f1_macro"],
                hybrid_comparison[k]["val_metrics"]["f1_macro"],
            ),
        )
    else:
        best_w_key = "w_rule_0.00"
    chosen_w_rule = float(best_w_key.split("_")[-1])
    print(f"[*] Chosen hybrid rule weight: {chosen_w_rule:.2f}")

    # Log per-scenario breakdown on chosen hybrid weight
    for (cat, txt, exp_y), mlp, rinfo in zip(suite, suite_ml_probs, suite_rules):
        hp = hybrid_score(float(mlp), rinfo, chosen_w_rule)
        print(f"    Scenario [{cat:24s}] exp={exp_y} ml={mlp:.3f} rule={rinfo['rule_score']:.3f} hybrid={hp:.3f}")

    # Tune uncertainty thresholds on validation hybrid probabilities
    val_final_probs = np.array([hybrid_score(float(p), r, chosen_w_rule) for p, r in zip(best_val_probs, val_rules)])
    uncertainty_cfg = tune_uncertainty_band(y_val, val_final_probs)
    print(f"[*] Tuned uncertainty band: {uncertainty_cfg}")

    # Evaluate ONCE on untouched sms_test.csv (both ML-only and Hybrid)
    test_ml_probs = best_pipe.predict_proba(X_test)[:, 1]
    test_rules = [analyze_rules(t) for t in X_test]
    test_hybrid_probs = np.array([hybrid_score(float(p), r, chosen_w_rule) for p, r in zip(test_ml_probs, test_rules)])

    test_ml_metrics = compute_metrics(y_test, test_ml_probs)
    test_hybrid_metrics = compute_metrics(y_test, test_hybrid_probs)
    test_per_source_ml = evaluate_per_source(test_df, test_ml_probs)
    test_per_source_hybrid = evaluate_per_source(test_df, test_hybrid_probs)

    # Also compute decided-only accuracy when excluding the uncertainty band
    lo_t, hi_t = uncertainty_cfg["low_threshold"], uncertainty_cfg["high_threshold"]
    decided_mask = (test_hybrid_probs <= lo_t) | (test_hybrid_probs >= hi_t)
    test_decided_metrics = compute_metrics(y_test[decided_mask], test_hybrid_probs[decided_mask]) if decided_mask.any() else {}

    # Unseen NCSU positive-only phishing recall (excluding templates seen in train)
    train_fps = set(train_df["template_fp"])
    unseen_ncsu = ncsu_df[~ncsu_df["template_fp"].isin(train_fps)].reset_index(drop=True)
    # Sample up to 3000 unseen NCSU campaigns deterministically for evaluation speed
    if len(unseen_ncsu) > 3000:
        unseen_ncsu_eval = unseen_ncsu.sample(n=3000, random_state=42).reset_index(drop=True)
    else:
        unseen_ncsu_eval = unseen_ncsu
    ncsu_ml_probs = best_pipe.predict_proba(unseen_ncsu_eval["text"].tolist())[:, 1]
    ncsu_rules = [analyze_rules(t) for t in unseen_ncsu_eval["text"].tolist()]
    ncsu_hybrid_probs = np.array([hybrid_score(float(p), r, chosen_w_rule) for p, r in zip(ncsu_ml_probs, ncsu_rules)])
    ncsu_eval_report = {
        "total_unseen_ncsu_campaigns": int(len(unseen_ncsu)),
        "evaluated_sample": int(len(unseen_ncsu_eval)),
        "ml_only_recall_at_0_5": round(float((ncsu_ml_probs >= 0.5).mean()), 4),
        "hybrid_recall_at_0_5": round(float((ncsu_hybrid_probs >= 0.5).mean()), 4),
        "hybrid_flagged_or_uncertain_rate": round(float((ncsu_hybrid_probs >= lo_t).mean()), 4),
    }
    print(f"[*] Untouched Test (ML-only): {test_ml_metrics}")
    print(f"[*] Untouched Test (Hybrid):  {test_hybrid_metrics}")
    print(f"[*] Unseen NCSU Phishing Eval: {ncsu_eval_report}")

    # Separate Email Corpus Experiment
    print("[+] Running separate Email Classification experiment...")
    email_report = run_email_experiment()
    print(f"[*] Email Experiment: {email_report['overall_test_metrics']}")

    # Save versioned production SMS pipeline
    model_path = MODELS_DIR / "spamguard_sms_pipeline_v3.joblib"
    joblib.dump(best_pipe, model_path)

    # Save comprehensive metadata for FastAPI /model/info and Model & Datasets UI page
    trained_at = datetime.now(timezone.utc).isoformat()
    model_metadata = {
        "model_name": "SpamGuard SMS Threat Classifier",
        "model_version": MODEL_VERSION,
        "selected_experiment": best_name,
        "algorithm": type(best_pipe.named_steps["clf"]).__name__,
        "calibration": "Platt/sigmoid calibration (3-fold CV)" if "Calibrated" in type(best_pipe.named_steps["clf"]).__name__ else "Native logistic probabilities",
        "vectorization": "FeatureUnion: Word TF-IDF (1-2 ngrams, max 25k) + Char_wb TF-IDF (3-5 ngrams, max 30k)",
        "hybrid_rule_weight": chosen_w_rule,
        "uncertainty_thresholds": uncertainty_cfg,
        "last_trained_utc": trained_at,
        "artifact_path": str(model_path.relative_to(BASE_DIR)),
        "channel": "sms",
        "training_split": {
            "selected_model_train_rows": int(len(best_tr_df)),
            "full_train_pool_rows": int(len(train_df)),
            "val_rows": int(len(val_df)),
            "test_rows": int(len(test_df)),
            "datasets_used_in_selected_train": best_tr_df["dataset"].value_counts().to_dict(),
            "origin_breakdown_in_selected_train": best_tr_df["origin"].value_counts().to_dict(),
        },
        "test_evaluation_ml_only": test_ml_metrics,
        "test_evaluation_hybrid": test_hybrid_metrics,
        "test_decided_excluding_uncertain": test_decided_metrics,
        "test_per_source_ml_only": test_per_source_ml,
        "test_per_source_hybrid": test_per_source_hybrid,
        "unseen_ncsu_phishing_positive_eval": ncsu_eval_report,
        "email_separate_experiment": email_report,
        "known_limitations": [
            "Trained on English SMS corpora; non-English or heavily code-mixed transliterated messages may fall back to uncertain or lower confidence.",
            "Scam-Shield training data masks some phone/long numbers (<PHONE_NUMBER>, <NUMBER>) and URLs (<URL>); entity normalization bridges this gap, though unseen brand look-alike domains rely on character n-grams and the rule engine.",
            "Trained as a supervised statistical NLP classifier (TF-IDF + linear model), NOT a generative LLM; does not understand deep multi-sentence conversational sarcasm.",
            "High-confidence Ham predictions indicate absence of learned spam/scam patterns, never an absolute safety guarantee against novel social engineering.",
        ],
    }
    (META_DIR / "model_metadata.json").write_text(json.dumps(model_metadata, indent=2), encoding="utf-8")
    (META_DIR / "model_comparison.json").write_text(json.dumps({
        "experiments_on_validation": comparison_results,
        "hybrid_vs_ml_comparison": hybrid_comparison,
        "selected_model": best_name,
        "chosen_rule_weight": chosen_w_rule,
    }, indent=2), encoding="utf-8")

    # Save 14-scenario verification breakdown
    suite_out = []
    for (cat, txt, exp_y), mlp, rinfo in zip(suite, suite_ml_probs, suite_rules):
        hp = hybrid_score(float(mlp), rinfo, chosen_w_rule)
        pred_lbl = "uncertain" if lo_t <= hp <= hi_t else ("spam" if hp >= 0.5 else "ham")
        suite_out.append({
            "category": cat,
            "expected": "spam" if exp_y == 1 else "ham",
            "predicted": pred_lbl,
            "ml_prob": round(float(mlp), 4),
            "rule_score": rinfo["rule_score"],
            "hybrid_prob": round(float(hp), 4),
            "reasons": [i["label"] for i in rinfo["indicators"]],
            "benign_signals": [i["label"] for i in rinfo["benign_signals"]],
        })
    (META_DIR / "scenario_suite_results.json").write_text(json.dumps(suite_out, indent=2), encoding="utf-8")

    # Write Markdown evaluation report
    md = [
        "# SpamGuard ML Evaluation Report",
        "",
        f"- **Model Version:** `{MODEL_VERSION}`",
        f"- **Selected Model:** `{best_name}` (`{model_metadata['algorithm']}`)",
        f"- **Trained UTC:** `{trained_at}`",
        f"- **Hybrid Rule Weight:** `{chosen_w_rule:.2f}`",
        f"- **Uncertainty Band:** `[{lo_t:.2f}, {hi_t:.2f}]` (coverage on val: `{uncertainty_cfg['decided_coverage']:.2%}`)",
        "",
        "## Validation Model Comparison (`sms_val.csv`, n=1,983 real SMS)",
        "",
        "| Experiment | Train Rows | Accuracy | Macro F1 | Spam Recall | Spam Precision | ROC-AUC | PR-AUC | Brier |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for ename, er in comparison_results.items():
        vm = er["val_metrics"]
        md.append(
            f"| {ename} | {er['train_rows']} | {vm['accuracy']:.4f} | {vm['f1_macro']:.4f} | "
            f"{vm['spam_recall']:.4f} | {vm['spam_precision']:.4f} | {vm['roc_auc']:.4f} | "
            f"{vm['pr_auc']:.4f} | {vm['brier_score']:.4f} |"
        )
    md.extend([
        "",
        "## Untouched Test Set Results (`sms_test.csv`, n=2,055 real SMS)",
        f"- **ML-only:** Accuracy `{test_ml_metrics['accuracy']:.4f}`, Macro F1 `{test_ml_metrics['f1_macro']:.4f}`, Spam Recall `{test_ml_metrics['spam_recall']:.4f}`, Spam Precision `{test_ml_metrics['spam_precision']:.4f}`, ROC-AUC `{test_ml_metrics['roc_auc']:.4f}`",
        f"- **Hybrid (w_rule={chosen_w_rule:.2f}):** Accuracy `{test_hybrid_metrics['accuracy']:.4f}`, Macro F1 `{test_hybrid_metrics['f1_macro']:.4f}`, Spam Recall `{test_hybrid_metrics['spam_recall']:.4f}`, Spam Precision `{test_hybrid_metrics['spam_precision']:.4f}`, ROC-AUC `{test_hybrid_metrics['roc_auc']:.4f}`",
        f"- **Decided-only (excluding uncertain band):** Accuracy `{test_decided_metrics.get('accuracy', 0):.4f}`, Macro F1 `{test_decided_metrics.get('f1_macro', 0):.4f}` (n={test_decided_metrics.get('n', 0)})",
        f"- **Unseen NCSU Phishing Positive Eval (n={ncsu_eval_report['evaluated_sample']}):** ML-only recall `{ncsu_eval_report['ml_only_recall_at_0_5']:.4f}`, Hybrid recall `{ncsu_eval_report['hybrid_recall_at_0_5']:.4f}`",
        "",
        "## Separate Email Experiment (`email_corpus.csv`)",
        f"- Train `{email_report['train_rows']}` / Test `{email_report['test_rows']}` -> Accuracy `{email_report['overall_test_metrics']['accuracy']:.4f}`, Macro F1 `{email_report['overall_test_metrics']['f1_macro']:.4f}`, Spam Recall `{email_report['overall_test_metrics']['spam_recall']:.4f}`",
    ])
    (META_DIR / "model_evaluation_report.md").write_text("\n".join(md), encoding="utf-8")
    print("Training & evaluation reports saved to artifacts/metadata/.")


if __name__ == "__main__":
    main()
