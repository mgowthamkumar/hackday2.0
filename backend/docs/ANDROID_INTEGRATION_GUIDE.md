# LoanShield AI — Android Application & SMS Share Integration Guide

## 1. Selected Android Architecture

LoanShield AI uses **Capacitor 7 (`@capacitor/core`, `@capacitor/android`, `@capacitor/app`)** wrapping the existing React + TypeScript + Vite 6 application inside an Android Gradle project (`android/`), paired with a custom Java Capacitor plugin (`LoanShieldSharePlugin`) and pure-Java Share Intent processor (`ShareIntentProcessor`).

### Why Capacitor 7 Over a Separate Native Rewrite
- **Preserves existing investments**: Reuses the validated offline ONNX Runtime Web engine (`loanshield_classifier.onnx`), Web Worker preprocessing pipeline, IndexedDB storage (`loanshield_db`), local jsPDF export, English/Tamil/Hindi UI, and light/dark Warm Ivory theme.
- **Avoids duplicate fraud logic**: Prevents maintaining a second Android-only classifier while enabling native Android `ACTION_SEND` (`text/plain`) SMS sharing and seamless integration with the FastAPI Unified AI Risk Engine (`POST /api/v1/ai-risk/analyze` + `POST /api/v1/ai-explainability/explain`).

---

## 2. Native Share Intent & App Lifecycle

- **Manifest Registration** (`android/app/src/main/AndroidManifest.xml`):
  - `MainActivity` registers an `<intent-filter>` for `android.intent.action.SEND` with `CATEGORY_DEFAULT` and `mimeType="text/plain"`.
  - Uses `android:launchMode="singleTask"` so both **cold start** (`onCreate`) and **warm start** (`onNewIntent`) reuse the single `MainActivity` cleanly.
  - Ignores `Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY` so re-opening from Recents never replays old messages.
- **Validation & Deduplication** (`ShareIntentProcessor.java` + `androidShareBridge.ts`):
  - Rejects empty, whitespace-only, null-byte, invalid-action, or non-`text/*` intents.
  - Preserves exact original SMS content verbatim (Tamil, Hindi, Tanglish, English, URLs, currency symbols) up to 2,000 characters and extracts optional sender metadata (`EXTRA_SUBJECT` / DLT headers).
  - Suppresses accidental duplicate share deliveries within a 3,000 ms sliding window using SHA-256 / FNV fingerprints.
  - Persists pending unreviewed imports in volatile `sessionStorage` so Android process recreation preserves the review screen until analyzed or canceled.
- **Back Navigation**: `@capacitor/app` `backButton` listener routes hardware back presses across React Router history before exiting at `/`.

---

## 3. Privacy, Permissions & Android Security

- **Zero Inbox Reading**: `READ_SMS`, `RECEIVE_SMS`, and `READ_CONTACTS` are **never** declared in `AndroidManifest.xml`. Only `INTERNET` and `ACCESS_NETWORK_STATE` are requested.
- **Backup & Cleartext Hardening**:
  - `android:allowBackup="false"` prevents unencrypted ADB/cloud backups of app state.
  - `android:usesCleartextTraffic="false"` and `res/xml/network_security_config.xml` block plain HTTP in release builds (debug overrides permit only `10.0.2.2`, `127.0.0.1`, `localhost`).
- **WebView & Logging Hardening**:
  - `MainActivity.hardenWebViewSettings()` disables `AllowFileAccessFromFileURLs`, `AllowUniversalAccessFromFileURLs`, `AllowContentAccess`, and `SaveFormData`.
  - `LoanShieldSharePlugin` never writes SMS contents or PII to Android Logcat.
- **Non-Production Fallback Restrictions**:
  - Remote backend URLs require `https://` (`validateBackendApiUrl`).
  - Bearer JWT tokens are held only in volatile `sessionStorage` (`clearSessionAuthToken()` clears automatically on HTTP 401/403).

---

## 4. Explicit Consent, AI Flow & Offline Handling

1. User taps **Share** in Android Messages and picks **LoanShield AI**.
2. LoanShield AI opens `/scanner` directly to the **Import Review Panel** (`SmsImportPanel`), preserving the raw SMS text, optional sender, and non-clickable extracted URLs.
3. Nothing is analyzed or uploaded automatically. The user chooses either:
   - **On-Device Offline AI (Default)**: Runs strictly locally inside the ONNX Web Worker (`ml/models/loanshield_classifier.onnx`), never leaving the phone.
   - **Unified Backend AI Risk Engine (HTTPS)**: Requires explicit consent checkbox + configured HTTPS URL, calling `POST /api/v1/ai-risk/analyze` and `POST /api/v1/ai-explainability/explain`.
4. **Offline / Failure Honesty**:
   - If the device is offline, network fails, authentication expires (`401`), or backend engines return `unavailable` / `failed`, LoanShield AI reports the exact error without fabricating safety and offers an explicit manual button to run the limited local ONNX fallback instead.
   - When the backend returns `analysis_status: "partial"`, a dedicated notice displays `limitation_statement` and explains which checks were unavailable.
   - The `0–100` risk score is explicitly labeled as a heuristic indicator, never a fraud probability.

---

## 5. Build, Sync & Test Commands

```powershell
# Build Android web bundle (relative ./ base) and sync Capacitor assets
npm run cap:sync

# Standard GitHub Pages production build (/hackday2.0/ base preserved)
npm run build

# Verify Android manifest, native Share bridge, HTTPS API client, and storage dedup
node tests/verify_android_share_and_api.cjs
```

### Native Android Build (Requires JDK 17 + Android SDK + Gradle)

```powershell
cd android
.\gradlew.bat testDebugUnitTest      # Runs ShareIntentProcessorTest JUnit tests
.\gradlew.bat assembleDebug          # Builds debug APK (permits 10.0.2.2 dev backend)
.\gradlew.bat assembleRelease        # Builds hardened release APK/AAB
.\gradlew.bat connectedAndroidTest   # Runs ShareIntentInstrumentedTest on emulator/device
```

---

## 6. Known Limitations & Environment Notes

- **Host Build Toolchain**: In environments without JDK 17 / Android SDK / ADB / emulator installed, `npx cap sync android` and JS/static security verification execute cleanly, while Gradle compilation (`assembleDebug`, `testDebugUnitTest`, `connectedAndroidTest`) requires running on an Android Studio / CI runner with JDK 17 and Android SDK API 35.
- **No Cloud Storage of Private SMS**: Backend semantic search only runs when authenticated with a verified JWT and does not persist raw private SMS text on the server.
