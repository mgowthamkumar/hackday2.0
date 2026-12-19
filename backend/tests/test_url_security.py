"""Deterministic automated tests for LoanShield AI URL & phishing security engine."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.main import app
from backend.services.url_security_service import (
    IndicatorReason,
    InvalidUrlError,
    NoOpThreatIntelligenceProvider,
    ReputationResult,
    SafeHttpThreatIntelligenceProvider,
    analyze_message_phishing,
    analyze_message_urls,
    analyze_url,
    calculate_url_risk,
    detect_brand_impersonation,
    detect_shortener,
    extract_urls,
    normalize_url,
)


class TestUrlAndPhishingSecurityEngine(unittest.TestCase):
    def test_01_normal_https_url(self) -> None:
        res = analyze_url("https://example.org/loan-info")
        self.assertEqual(res.status, "ok")
        self.assertEqual(res.risk_level, "Low")
        self.assertLess(res.risk_score, 25)

    def test_02_http_url_flagged_not_assumed_safe(self) -> None:
        res = analyze_url("http://example-finance.com/apply")
        codes = {i["code"] for i in res.indicators}
        self.assertIn("HTTP_INSECURE", codes)
        self.assertGreaterEqual(res.risk_score, 20)

    def test_03_multiple_urls_in_one_sms(self) -> None:
        sms = "Check https://hdfcbank.com or claim bonus at http://bit.ly/free-cash and http://192.168.1.50/kyc"
        urls = extract_urls(sms)
        self.assertEqual(len(urls), 3)
        report = analyze_message_urls(sms)
        self.assertEqual(report["urls_found"], 3)
        self.assertIn(report["overall_risk_level"], ("High", "Critical"))

    def test_04_trailing_punctuation_and_plain_numbers(self) -> None:
        sms = "Pay Rs. 999.50 at https://fake-loan.tk/claim?id=10, or call (www.example.com/help)."
        urls = extract_urls(sms)
        self.assertEqual(urls, ["https://fake-loan.tk/claim?id=10", "www.example.com/help"])

    def test_05_shortened_urls_detected(self) -> None:
        self.assertTrue(detect_shortener("www.bit.ly").detected)
        res = analyze_url("https://tinyurl.com/offer-loan")
        codes = {i["code"] for i in res.indicators}
        self.assertIn("URL_SHORTENER", codes)
        self.assertGreaterEqual(res.risk_score, 30)

    def test_06_ip_address_urls_detected(self) -> None:
        res = analyze_url("http://198.51.100.42:8080/login")
        codes = {i["code"] for i in res.indicators}
        self.assertIn("IP_ADDRESS_HOST", codes)
        self.assertIn("UNUSUAL_PORT", codes)
        self.assertIn("HTTP_INSECURE", codes)
        self.assertIn(res.risk_level, ("High", "Critical"))

    def test_07_suspicious_domains_tlds_and_hyphens(self) -> None:
        res = analyze_url("https://fast-instant-loan-approval-online.xyz/claim-loan")
        codes = {i["code"] for i in res.indicators}
        self.assertIn("SUSPICIOUS_TLD", codes)
        self.assertIn("EXCESSIVE_HYPHENS", codes)
        self.assertIn("SUSPICIOUS_PATH_KEYWORDS", codes)

    def test_08_lookalike_financial_domains_and_typosquatting(self) -> None:
        res_embed = analyze_url("https://hdfcbank-kyc-update.tk/verify")
        codes_embed = {i["code"] for i in res_embed.indicators}
        self.assertIn("BRAND_IMPERSONATION", codes_embed)
        self.assertIn(res_embed.risk_level, ("High", "Critical"))

        res_typo = analyze_url("https://paytm1-verify.com/otp")
        codes_typo = {i["code"] for i in res_typo.indicators}
        self.assertTrue("BRAND_IMPERSONATION" in codes_typo or "BRAND_TYPOSQUATTING" in codes_typo)

    def test_09_punycode_domains(self) -> None:
        res = analyze_url("https://xn--sbi-kyc-80a.com/login")
        codes = {i["code"] for i in res.indicators}
        self.assertIn("IDNA_PUNYCODE", codes)

    def test_10_unicode_homograph_manipulation(self) -> None:
        # Cyrillic 'і' (U+0456) replacing Latin 'i' in sbibank
        res = analyze_url("https://sbіbank.com/login")
        codes = {i["code"] for i in res.indicators}
        self.assertIn("UNICODE_HOMOGRAPH", codes)
        self.assertIn("BRAND_TYPOSQUATTING", codes)

    def test_11_suspicious_subdomains_and_redirects(self) -> None:
        res = analyze_url(
            "https://kyc.verify.login.fake-claim-portal.com/step?redirect=http%3A%2F%2Fevil.tk"
        )
        codes = {i["code"] for i in res.indicators}
        self.assertIn("MANY_SUBDOMAINS", codes)
        self.assertIn("SUSPICIOUS_SUBDOMAIN", codes)
        self.assertIn("SUSPICIOUS_REDIRECT_PARAM", codes)

    def test_12_and_13_credential_harvesting_and_kyc_otp_phishing_sms(self) -> None:
        sms = (
            "URGENT: Account blocked! Your KYC expired. Update PAN and share OTP immediately "
            "at https://verify-rbi-kyc.tk/otp"
        )
        phish = analyze_message_phishing(sms)
        self.assertIn("urgency_threat", phish["matched_groups"])
        self.assertIn("kyc_identity", phish["matched_groups"])
        self.assertIn("otp_credentials", phish["matched_groups"])

        report = analyze_message_urls(sms)
        self.assertEqual(report["overall_risk_level"], "Critical")
        self.assertGreaterEqual(report["overall_risk_score"], 75)

        tamil_sms = "உங்கள் கணக்கு முடக்கப்படும்! உடனே ஓடிபி மற்றும் ஆதார் விவரங்களை https://rbi-kyc.tk இல் உறுதிப்படுத்துங்கள்."
        t_report = analyze_message_urls(tamil_sms)
        self.assertGreaterEqual(len(t_report["message_phishing_signals"]["matched_groups"]), 2)

    def test_14_and_15_legitimate_banking_urls_and_sms_links(self) -> None:
        is_official, reasons = detect_brand_impersonation("netbanking.hdfcbank.com", "hdfcbank.com")
        self.assertTrue(is_official)
        self.assertEqual(reasons, [])

        legit_res = analyze_url("https://www.onlinesbi.sbi/personal")
        self.assertTrue(legit_res.domain_info["is_official_brand_domain"])
        self.assertEqual(legit_res.risk_level, "Low")
        self.assertEqual(legit_res.risk_score, 0)

        legit_sms = "View your monthly loan statement on https://www.hdfcbank.com"
        legit_report = analyze_message_urls(legit_sms)
        self.assertEqual(legit_report["overall_risk_level"], "Low")

    def test_16_invalid_urls_rejected(self) -> None:
        for bad in ("", "   ", "hello world", "http://", "not_a_domain"):
            with self.assertRaises(InvalidUrlError):
                normalize_url(bad)

    def test_17_unsafe_url_schemes_rejected_safely(self) -> None:
        for unsafe in ("javascript:alert(1)", "file:///etc/passwd", "data:text/html,<script>"):
            res = analyze_url(unsafe)
            self.assertEqual(res.status, "unsafe_scheme")
            self.assertEqual(res.risk_level, "Critical")
            self.assertEqual(res.indicators[0]["code"], "UNSAFE_URL_SCHEME")

    def test_18_malformed_url_encoding_flagged(self) -> None:
        res = analyze_url("https://example-loan.com/apply?a=%ZZ")
        codes = {i["code"] for i in res.indicators}
        self.assertIn("MALFORMED_URL_ENCODING", codes)

    def test_19_and_20_risk_score_bounds_and_duplicate_dedup(self) -> None:
        dup_reasons = [
            IndicatorReason("HTTP_INSECURE", "http", "medium", "structure", 20),
            IndicatorReason("HTTP_INSECURE", "http duplicate", "medium", "structure", 20),
            IndicatorReason("IP_ADDRESS_HOST", "ip", "high", "domain", 40),
        ]
        assessment = calculate_url_risk(dup_reasons)
        self.assertEqual(assessment.risk_score, 60)
        self.assertEqual(assessment.risk_level, "High")
        self.assertEqual(assessment.score_type, "heuristic_indicator_score")

    def test_21_batch_analysis_handles_mixed_valid_and_invalid(self) -> None:
        with TestClient(app) as client:
            res = client.post(
                "/api/v1/url-security/analyze/batch",
                json={
                    "urls": [
                        "https://www.hdfcbank.com",
                        "http://bit.ly/test-loan",
                        "not a valid url",
                        "javascript:alert(1)",
                    ]
                },
            )
            self.assertEqual(res.status_code, 200)
            data = res.json()
            self.assertEqual(data["count"], 4)
            self.assertEqual([r["status"] for r in data["results"]], ["ok", "ok", "invalid_url", "unsafe_scheme"])

    def test_22_external_reputation_unavailable_and_ssrf_blocked(self) -> None:
        noop = NoOpThreatIntelligenceProvider()
        rep_local = noop.lookup_domain("example.com")
        self.assertEqual(rep_local.status, "unavailable")

        # SSRF blocked for private loopback URL
        ssrf_provider = SafeHttpThreatIntelligenceProvider(endpoint_url="https://127.0.0.1/check")
        self.assertEqual(ssrf_provider.lookup_domain("example.com").status, "unavailable")

        # Graceful timeout / exception handling with API key hidden
        with patch("httpx.Client.get", side_effect=TimeoutError("timed out")):
            timeout_provider = SafeHttpThreatIntelligenceProvider(
                endpoint_url="https://intel.example.org/lookup",
                api_key="SECRET_INTEL_API_KEY",
            )
            rep = timeout_provider.lookup_domain("example.com")
            self.assertEqual(rep.status, "unavailable")
            self.assertNotIn("SECRET_INTEL_API_KEY", str(rep.detail))

        # Threat intelligence verdict increases score cleanly
        flagged_provider = NoOpThreatIntelligenceProvider()
        with patch.object(
            flagged_provider,
            "lookup_domain",
            return_value=ReputationResult(status="malicious", provider="mock-intel", detail="Known phish"),
        ):
            res = analyze_url("https://unknown-site.com/offer", reputation_provider=flagged_provider)
            codes = {i["code"] for i in res.indicators}
            self.assertIn("THREAT_INTEL_FLAGGED", codes)
            self.assertGreaterEqual(res.risk_score, 50)

    def test_23_fastapi_url_security_endpoints_and_validation(self) -> None:
        with TestClient(app) as client:
            h_res = client.get("/api/v1/url-security/health")
            self.assertEqual(h_res.status_code, 200)
            hdata = h_res.json()
            self.assertEqual(hdata["status"], "ready")
            self.assertFalse(hdata["external_network_required"])

            a_res = client.post(
                "/api/v1/url-security/analyze",
                json={"message": "Account blocked! Click http://bit.ly/rbi-kyc-otp and share OTP."},
            )
            self.assertEqual(a_res.status_code, 200)
            adata = a_res.json()
            self.assertEqual(adata["urls_found"], 1)
            self.assertIn(adata["overall_risk_level"], ("High", "Critical"))

            # Empty body / extra field validation -> 422
            self.assertEqual(client.post("/api/v1/url-security/analyze", json={}).status_code, 422)
            self.assertEqual(
                client.post("/api/v1/url-security/analyze", json={"url": "https://a.com", "extra": 1}).status_code,
                422,
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
