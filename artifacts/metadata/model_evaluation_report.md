# SpamGuard ML Evaluation Report

- **Model Version:** `spamguard-sms-v3.0.0`
- **Selected Model:** `logreg_word_char_real_plus_service_ham` (`LogisticRegression`)
- **Trained UTC:** `2026-12-05T13:31:15.684403+00:00`
- **Hybrid Rule Weight:** `0.15`
- **Uncertainty Band:** `[0.35, 0.65]` (coverage on val: `95.06%`)

## Validation Model Comparison (`sms_val.csv`, n=1,983 real SMS)

| Experiment | Train Rows | Accuracy | Macro F1 | Spam Recall | Spam Precision | ROC-AUC | PR-AUC | Brier |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| multinomial_nb_word | 29534 | 0.9067 | 0.9037 | 0.9522 | 0.8914 | 0.9708 | 0.9788 | 0.0716 |
| logreg_word | 29534 | 0.9188 | 0.9176 | 0.9132 | 0.9424 | 0.9768 | 0.9816 | 0.0610 |
| logreg_word_char | 29534 | 0.9506 | 0.9498 | 0.9460 | 0.9665 | 0.9875 | 0.9901 | 0.0417 |
| linear_svc_word_char_calibrated | 29534 | 0.9491 | 0.9481 | 0.9531 | 0.9573 | 0.9847 | 0.9886 | 0.0445 |
| logreg_word_char_real_only | 12722 | 0.9692 | 0.9685 | 0.9823 | 0.9643 | 0.9923 | 0.9930 | 0.0290 |
| logreg_word_char_real_plus_service_ham | 17634 | 0.9642 | 0.9635 | 0.9699 | 0.9673 | 0.9903 | 0.9909 | 0.0334 |
| logreg_word_char_weighted_all | 29534 | 0.9632 | 0.9624 | 0.9725 | 0.9632 | 0.9904 | 0.9916 | 0.0348 |
| linear_svc_word_char_real_only | 12722 | 0.9652 | 0.9644 | 0.9832 | 0.9569 | 0.9905 | 0.9901 | 0.0276 |
| logreg_word_char_plus_aug2025 | 33185 | 0.9516 | 0.9508 | 0.9460 | 0.9683 | 0.9881 | 0.9904 | 0.0411 |

## Untouched Test Set Results (`sms_test.csv`, n=2,055 real SMS)
- **ML-only:** Accuracy `0.9640`, Macro F1 `0.9632`, Spam Recall `0.9686`, Spam Precision `0.9686`, ROC-AUC `0.9922`
- **Hybrid (w_rule=0.15):** Accuracy `0.9635`, Macro F1 `0.9627`, Spam Recall `0.9678`, Spam Precision `0.9686`, ROC-AUC `0.9926`
- **Decided-only (excluding uncertain band):** Accuracy `0.9796`, Macro F1 `0.9791` (n=1961)
- **Unseen NCSU Phishing Positive Eval (n=3000):** ML-only recall `0.9053`, Hybrid recall `0.9053`

## Separate Email Experiment (`email_corpus.csv`)
- Train `10923` / Test `2726` -> Accuracy `0.9875`, Macro F1 `0.9869`, Spam Recall `0.9794`