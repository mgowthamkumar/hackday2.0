# LoanShield AI — Classifier & Unified Risk Engine Evaluation Report

- **Evaluated at**: `2026-12-19T17:09:53.970093+00:00`
- **Execution provenance**: `synthetic_offline_evaluation_with_real_sklearn_url_and_rules`
- **Classifier version**: `v1.0.0-sklearn`
- **Classifier SHA-256 (verified read-only)**: `8142a89b11dfe827bc833bcf814899e1892d98ac349933d49ac07e05a9f279b2`

## 1. Evaluation Dataset Metadata (Synthetic Only)

- **Mode**: `combined_synthetic` (`is_synthetic=True`)
- **Total unique evaluation messages**: `101`
- **Training/val leakage removed**: `0`
- **Split method**: `disjoint_template_holdout` (seed `42`)
- **Class distribution**: `{"Phishing": 21, "Scam": 50, "Legitimate": 15, "Spam": 15}`
- **Language distribution**: `{"tanglish": 18, "tamil": 20, "mixed": 12, "english": 35, "hindi": 16}`

> **Warning**: All evaluation records are synthetic multilingual templates; metrics reflect held-out synthetic test performance and must not be extrapolated to real-world carrier SMS traffic.

## 2. Scikit-learn Classifier Metrics

- **Accuracy**: `0.9307`
- **Macro F1**: `0.9198` | **Weighted F1**: `0.9293`
- **Macro Precision**: `0.9535` | **Macro Recall**: `0.895`

| Class | Precision | Recall | F1-score | FPR | FNR | Support |
|---|---:|---:|---:|---:|---:|---:|
| Legitimate | 0.9231 | 0.8000 | 0.8571 | 0.0116 | 0.2000 | 15 |
| Spam | 1.0000 | 0.8000 | 0.8889 | 0.0000 | 0.2000 | 15 |
| Scam | 0.8909 | 0.9800 | 0.9333 | 0.1176 | 0.0200 | 50 |
| Phishing | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 21 |

## 3. Calibration & Probability Reliability

- **Multi-class Brier Score**: `0.0917`
- **Top-label Expected Calibration Error (ECE, 10 bins)**: `0.1228`
- **Caveat**: Empirical ECE and Brier scores above are measured strictly on synthetic evaluation data. Because the dataset is small and synthetic, these numbers do not prove real-world statistical calibration.

## 4. Unified AI Risk Engine Evaluation (Separate Heuristic System)

- **Execution mode**: `offline_local_classifier_url_rules_with_bge_and_pgvector_unavailable`
- **Note**: The 0-100 risk_score is a deterministic heuristic composite across available signals, NOT a calibrated statistical probability of fraud.
- **Scam + Phishing Detection Rate (>= Medium Risk)**: `1.0`
- **Scam + Phishing Detection Rate (>= High Risk)**: `0.9859`
- **Legitimate False Alarm Rate (>= Medium Risk)**: `0.2`
- **Risk Category Distribution**: `{"High Risk": 51, "Critical Risk": 25, "Safe": 8, "Medium Risk": 13, "Low Risk": 4}`

### Threshold Sensitivity Analysis (Without Changing Production Defaults)

| Score Cutoff | Production Default? | Fraud Detection Rate | Legitimate False Alarm Rate | Precision | F1 |
|---:|:---:|---:|---:|---:|---:|
| 25.0 | No | 1.0000 | 0.2000 | 0.9595 | 0.9793 |
| 30.0 | Yes (Medium) | 1.0000 | 0.2000 | 0.9595 | 0.9793 |
| 40.0 | No | 0.9859 | 0.2000 | 0.9589 | 0.9722 |
| 50.0 | No | 0.9859 | 0.2000 | 0.9589 | 0.9722 |
| 55.0 | No | 0.9859 | 0.2000 | 0.9589 | 0.9722 |
| 65.0 | No | 0.6761 | 0.0000 | 1.0000 | 0.8067 |

## 5. Known Limitations

- Evaluation uses synthetic multilingual SMS templates (no real-world carrier SMS traffic).
- During offline evaluation, BGE embeddings and PostgreSQL pgvector semantic search are disabled, producing partial-mode risk assessments.
- The 0-100 risk score from AiRiskEngine is a heuristic composite across signals rather than a calibrated fraud probability.
- Small class counts in synthetic splits limit statistical power for reliability curves and ECE stability.
