# LoanShield AI — Multilingual On-Device ML Module (`backend1`)

This directory contains the lightweight, privacy-first AI/ML pipeline for automatic loan-fraud classification across **English, Tamil (`தமிழ்`), Tanglish, Hindi (`हिन्दी`), and mixed-language** messages.

All inference is designed to run **100% on-device** (no external cloud message-analysis API).

## Directory Layout

```text
ml/
├── datasets/
│   ├── generate_dataset.py     # Disjoint synthetic multilingual dataset generator
│   ├── train.csv               # Training split
│   ├── val.csv                 # Validation split
│   └── test.csv                # Held-out test split
├── preprocessing/
│   ├── language_detector.py    # Unicode script + lexical Tanglish/Hinglish detector
│   └── normalize.py            # Tanglish/Hinglish enrichment + URL/currency masking
├── training/
│   ├── indicators.py           # Bilingual/trilingual warning indicator & phrase extractor
│   ├── explain.py              # Simple-language EN/TA/HI explanation & action generator
│   └── train_classifier.py     # Lightweight char-wb TF-IDF + LogisticRegression trainer
├── evaluation/
│   └── evaluate_model.py       # Overall & per-language accuracy, precision, recall, F1, confusion matrix
├── export/
│   ├── export_onnx.py          # Exports classifier to ONNX + checks ORT numerical parity
│   └── infer_onnx.py           # End-to-end ONNX Runtime pipeline matching contracts/
├── models/
│   ├── loanshield_classifier.onnx  # ONNX classifier (numeric float32 tensor input for browser WASM)
│   ├── tokenizer_vocab.json        # Character n-gram vocabulary & IDF weights
│   ├── model_metadata.json         # Tensor specs, version, classes, supported languages
│   └── evaluation_report.json      # Measured metrics on held-out test.csv
├── tests/
│   └── test_pipeline.py        # Unit & integration tests
└── requirements.txt
```

## Model Choice for Smartphone Browsers

Instead of shipping a ~500 MB–1.1 GB transformer checkpoint to mobile browsers, LoanShield AI uses:
1. **Multilingual Character-WB TF-IDF (`ngram_range=(2, 5)`, `3500` features)** exported to `ml/models/tokenizer_vocab.json` — naturally handles English, Tamil Unicode, Devanagari Hindi, Tanglish spelling variants, and mixed-script text.
2. **Calibrated Multinomial Logistic Regression** exported to `ml/models/loanshield_classifier.onnx` with standard `float32` tensor inputs (`tfidf_features: [batch_size, num_features]`) and `zipmap=False` outputs (`label`, `probabilities`), ensuring full compatibility with `onnxruntime-web` WASM in mobile browsers.

## Running Locally

```bash
pip install -r ml/requirements.txt
python ml/datasets/generate_dataset.py
python ml/training/train_classifier.py
python ml/export/export_onnx.py
python ml/evaluation/evaluate_model.py
python ml/export/infer_onnx.py
python -m unittest ml/tests/test_pipeline.py -v
```

## Integration Contract

Shared schemas and category definitions live in `contracts/`:
- `contracts/analysis-schema.json`
- `contracts/fraud-categories.json`
- `contracts/supported-languages.json`
- `contracts/example-outputs.json`
