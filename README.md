# LoanShield AI — Detect Before You Trust

On-device multilingual fake-loan message and suspicious-link detection platform supporting **English**, **Tamil**, **Tanglish**, and **Hindi**, with a supporting FastAPI AI Risk Engine & Explainability backend and a Capacitor Android application.

## Components

- **Frontend PWA (`src/`)**: React 18 + TypeScript + Vite + Tailwind CSS + local ONNX Runtime Web Worker (`ml/models/loanshield_classifier.onnx`), IndexedDB history, and client-side jsPDF report export.
- **Authentication**: Supabase email OTP and Google OAuth sign-in. Message scanning does not require an account.
- **Manual message import**: Users can paste text, import a plain-text file, or share a selected SMS, WhatsApp, or Gmail message to LoanShield. No Gmail API access or automatic inbox reading is used.
- **Android Wrapper (`android/`)**: Capacitor 7 Android project (`ai.loanshield.app`) supporting user-initiated `ACTION_SEND` (`text/plain`) Share Intent intake. See [backend/docs/ANDROID_INTEGRATION_GUIDE.md](backend/docs/ANDROID_INTEGRATION_GUIDE.md).
- **Supporting Backend (`backend/`)**: FastAPI services for BGE embeddings, Scikit-learn SMS classification, PostgreSQL + pgvector semantic search, URL security, Unified AI Risk Engine, and AI Explainability & Evaluation. See [backend/README.md](backend/README.md).

## Android Setup & Build

```bash
# Install dependencies and sync web bundle to android/
npm install
npm run cap:sync

# Open Android Studio or run Gradle with JDK 17 & Android SDK installed
cd android
./gradlew testDebugUnitTest
./gradlew assembleDebug
```

## Web & Backend Commands

```bash
# Production PWA build (/hackday2.0/ base for GitHub Pages)
npm run build

# Node verification suites
node tests/verify_android_share_and_api.cjs
node tests/verify_parity_and_services.cjs
node tests/verify_worker_and_storage.cjs

# Supporting backend server & tests
uvicorn backend.main:app --reload --port 8000
python -m unittest discover -s backend/tests -p "test_*.py" -v
```
