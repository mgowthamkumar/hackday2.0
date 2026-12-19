# LoanShield AI — URL and Phishing Detection Engine Guide

## 1. Architecture Overview

`backend/services/url_security_service.py` provides a **local-first, zero-navigation** URL and phishing inspection engine for SMS messages. It never fetches, resolves, redirects, or executes extracted links, and runs independently from BGE embeddings (Implementation 1), the Scikit-learn classifier (Implementation 2), and pgvector (Implementation 3).

---

## 2. URL Extraction & Domain Normalization

- **`extract_urls(text)`**: Extracts `http://`, `https://`, protocol-less (`www.*`, known TLDs, IPv4 links), and unsafe schemes (`javascript:`, `file:`, `data:`, etc.) embedded in SMS text while stripping trailing punctuation (`.,;:!?)`) and ignoring numeric currency values like `Rs. 999.50`.
- **`normalize_url(raw_url)`**:
  - Enforces scheme allowlisting (`http`, `https` only; rejects `javascript:`, `data:`, `file:`, `vbscript:`, `ftp:` via `UnsafeUrlSchemeError`).
  - Validates port ranges (`1–65535`), flags non-standard ports, detects embedded `@` userinfo, detects malformed percent-encoding, and converts internationalized domains (`IDNA`) safely to detect Punycode (`xn--`) and non-ASCII Unicode characters.

---

## 3. Structural & Domain Impersonation Analysis

- **`detect_shortener(domain)`**: Matches normalized domains against a configurable shortener set (`bit.ly`, `tinyurl.com`, `t.co`, `cutt.ly`, `shorturl.at`, `rb.gy`, etc.) without following redirects.
- **`detect_brand_impersonation(host, effective_domain)`**:
  - Checks an official protected financial domain whitelist (`DEFAULT_PROTECTED_BRANDS`: major Indian banks, UPI apps, RBI, UIDAI, Income Tax, DigiLocker).
  - Official domains (e.g., `onlinesbi.sbi`, `www.hdfcbank.com`) are marked `is_official_brand_domain=True` and **not** falsely flagged.
  - Non-official domains embedding a protected brand (`hdfcbank-kyc-update.tk`) or using Cyrillic/Greek/digit lookalike homoglyphs (`hdfcb4nk`, `sbіbank`) trigger `BRAND_IMPERSONATION` or `BRAND_TYPOSQUATTING`.
- **Structural Signals**: Raw/hex/integer IP hosts, excessive subdomains, suspicious subdomain tokens (`kyc`, `login`, `verify`), suspicious TLDs (`.tk`, `.xyz`, `.loan`, `.click`, `.top`), excessive hyphens/length, redirect query params (`redirect=`, `next=`, `url=`), and non-HTTPS HTTP protocol (`HTTP` warning; `HTTPS` is never treated as proof of legitimacy).

---

## 4. Phishing Keywords, Explainability & Heuristic Risk Scoring

- **`analyze_message_phishing(message)`**: Evaluates English, Tamil, and Tanglish signal groups (`urgency_threat`, `kyc_identity`, `otp_credentials`, `financial_lure`). Isolated single keywords yield low caution weights; combinations (`urgency + credentials`) escalate appropriately.
- **`calculate_url_risk(indicators, reputation)`**:
  - Deduplicates identical indicator codes per URL (`seen_codes`) to prevent double-counting.
  - Produces a bounded **`0–100` heuristic indicator score** (`score_type="heuristic_indicator_score"`) mapped to `Low` (`0–24`), `Medium` (`25–49`), `High` (`50–74`), or `Critical` (`75–100`).
  - Explicitly distinguishes heuristic indicator scoring from calibrated probability predictions.
- Every reason returns `{ code, message, severity, category }`.

---

## 5. Optional Threat Intelligence Interface

- `ThreatIntelligenceProvider` defaults to `NoOpThreatIntelligenceProvider` (`status="unavailable"`, zero external network calls, never fabricates clean status).
- Optional `SafeHttpThreatIntelligenceProvider` enforces HTTPS-only endpoints, blocks private/loopback/link-local SSRF targets, applies `timeout_sec=2.0`, caps responses at `64 KB`, disables HTTP redirects, caches results with TTL, and keeps API keys out of responses/logs.

---

## 6. FastAPI Endpoints & Configuration

- `GET /api/v1/url-security/health`
- `POST /api/v1/url-security/analyze` — Accepts `{"url": "...", "message": "..."}` (either or both).
- `POST /api/v1/url-security/analyze/batch` — Accepts `{"urls": [...]}` (up to 64 items).

Optional env vars (for external threat intel only):
- `LOANSHIELD_THREAT_INTEL_URL` (HTTPS endpoint)
- `LOANSHIELD_THREAT_INTEL_KEY` (Bearer secret, optional)

---

## 7. Security Protections & Known Limitations

- Never fetches, opens, or follows extracted URLs; rejects `javascript:`, `file:`, `data:`, `vbscript:`.
- **Limitations**: Without an external reputation API or WHOIS feed, newly registered innocuous-looking `.com` domains without impersonation/keyword/redirect anomalies may score `Low` — users are always advised that a low URL score or HTTPS certificate does not guarantee legitimacy.

---

## 8. Running Tests

```powershell
python -m unittest backend/tests/test_url_security.py -v
```
