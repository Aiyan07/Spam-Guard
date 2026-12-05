# SpamGuard Dataset Quality Report

## Workspace Legacy Audit (`dataset/spam.csv`)
- Raw rows: **5573**
- Label distribution: `{'ham': 4825, 'spam': 748}`
- Rows with truncated fields across Unnamed columns: `{'Unnamed: 2': 50, 'Unnamed: 3': 12, 'Unnamed: 4': 6}`
- Exact duplicates: **415**

## External & Benchmark Datasets

| Dataset | Raw Rows | Invalid Label | Empty/Short | Exact Dupes | Usable (Dedup) | Ham (0) | Spam/Smishing (1) |
|---|---:|---:|---:|---:|---:|---:|---:|
| uci_sms | 5574 | 0 | 0 | 415 | 5159 | 4517 | 642 |
| mendeley_mishra_soni | 5971 | 0 | 0 | 140 | 5831 | 4834 | 997 |
| scam_shield_sms | 32385 | 0 | 0 | 0 | 32385 | 12240 | 20145 |
| scam_shield_email | 10449 | 0 | 0 | 0 | 10449 | 5499 | 4950 |
| scam_shield_chat_excluded_from_sms | 5548 | - | - | - | - | - | - |
| ncsu_phishing_campaigns_en | 34801 | 0 | 0 | 7098 | 27703 | 0 | 27703 |
| mendeley_balanced_2025 | 10191 | 0 | 0 | 2780 | 7411 | 3393 | 4018 |
| spamassassin_public_corpus | 3250 | 0 | 0 | 50 | 3200 | 2720 | 480 |

## Leak-Free SMS Split Summary
- Training rows: **29534** (`{'1': 18558, '0': 10976}`)
- Validation rows: **1983** (`{'1': 1129, '0': 854}`)
- Untouched Test rows: **2055** (`{'1': 1180, '0': 875}`)
- Zero exact-hash leakage: `True`
- Zero template-fingerprint leakage: `True`

## Notes & Missing Workspace Files
- GCT_phase1_100k.csv, gct_filtered.csv, and filter_dataset.py referenced in the prompt were not present in the workspace repository, so GCT schema/55.3% claims could not be directly inspected.