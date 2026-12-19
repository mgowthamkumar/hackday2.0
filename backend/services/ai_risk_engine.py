"""Unified AI Risk Engine orchestrating BGE embeddings, Scikit-learn classification,
pgvector semantic search, URL & phishing security, and bilingual rule-based indicators.

Designed with strict partial-failure resilience, explainable deduplicated reasons,
no raw embedding/credential leakage, and privacy-first non-persistence defaults.
"""

from __future__ import annotations

import logging
import re
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Literal, Optional, Sequence, Set, Tuple

from backend.services.classifier_service import (
    ClassifierModelUnavailableError,
    SmsClassifierService,
    get_classifier_service,
)
from backend.services.embedding_service import (
    BGEEmbeddingService,
    EmbeddingModelUnavailableError,
    get_embedding_service,
    validate_embedding,
)
from backend.services.semantic_search_service import (
    SemanticSearchService,
    get_semantic_search_service,
)
from backend.services.sms_features import preprocess_classifier_text
from backend.services.url_security_service import analyze_message_urls
from backend.services.vector_db import VectorDatabaseUnavailableError

logger = logging.getLogger("loanshield.ai_risk_engine")

RiskCategoryLabel = Literal[
    "Safe",
    "Low Risk",
    "Medium Risk",
    "High Risk",
    "Critical Risk",
]
AnalysisStatusLabel = Literal["complete", "partial", "unavailable", "failed"]
ReasonSeverity = Literal["low", "medium", "high", "critical"]


class RiskEngineError(RuntimeError):
    """Base exception raised by the AI Risk Engine."""


class RiskEngineInputError(ValueError):
    """Raised when incoming SMS or batch input fails validation."""


@dataclass(frozen=True)
class AiRiskConfig:
    """Configurable weights and thresholds for deterministic risk fusion."""

    weight_classifier: float = 0.35
    weight_url: float = 0.30
    weight_rules: float = 0.25
    weight_semantic: float = 0.10

    semantic_top_k: int = 5
    semantic_min_similarity: float = 0.45

    threshold_low: float = 10.0
    threshold_medium: float = 30.0
    threshold_high: float = 55.0
    threshold_critical: float = 80.0

    max_batch_size: int = 32


@dataclass(frozen=True)
class RulePatternDefinition:
    indicator_code: str
    category: str
    severity: ReasonSeverity
    weight: int
    explanation: str
    patterns: Tuple[re.Pattern[str], ...]


# Bilingual fraud-rule library (English, Tamil, Tanglish, Hindi).
# Each rule fires at most once per message and is capped to avoid double-counting.
RULE_DEFINITIONS: Tuple[RulePatternDefinition, ...] = (
    RulePatternDefinition(
        indicator_code="OTP_HARVESTING_REQUEST",
        category="credential_theft",
        severity="critical",
        weight=45,
        explanation="Message asks you to share or confirm a confidential OTP, PIN, CVV, or password.",
        patterns=(
            re.compile(r"\b(?:share|send|confirm|enter|tell|provide|forward)\s+(?:your\s+)?(?:otp|pin|mpin|upi\s*pin|atm\s*pin|cvv|password)\b", re.I),
            re.compile(r"\b(?:otp|pin)\s*(?:share|batao|bhejo|sollunga|anuppunga|pannunga)\b", re.I),
            re.compile(r"(ஓடிபி|பின்\s*எண்|கடவுச்சொல்).{0,25}(பகிர|அனுப்ப|உள்ளிடு|சொல்ல)"),
            re.compile(r"(ओटीपी|पिन|पासवर्ड).{0,25}(बताएँ|बताएं|भेजें|साझा|दर्ज)"),
        ),
    ),
    RulePatternDefinition(
        indicator_code="ADVANCE_PAYMENT_REQUEST",
        category="advance_fee",
        severity="high",
        weight=40,
        explanation="Message demands an upfront payment, processing fee, GST, or verification fee before loan disbursement.",
        patterns=(
            re.compile(r"\b(?<!no\s)(?<!without\s)(?<!zero\s)(?:pay|send|transfer|deposit)\s+(?:₹|rs\.?|inr)?\s*\d[\d,]*(?:\s*(?:processing|registration|verification|advance|release|gst|service)\s*(?:fee|fees|charge|charges))?", re.I),
            re.compile(r"\b(?<!no\s)(?<!without\s)(?:processing|registration|advance|release|verification)\s*(?:fee|fees|charge|charges)\b", re.I),
            re.compile(r"\b(?:kattanam|katnam|panam\s*anup|fees?\s*kattunga|paisa\s*bhejo|fees?\s*bharo)\b", re.I),
            re.compile(r"(செயல்பாட்டு\s*கட்டணம்|முன்பண|கட்டணம்\s*செலுத்த|பணம்\s*அனுப்ப|प्रोसेसिंग\s*फ़ीस|अग्रिम\s*शुल्क|पैसे\s*भेजें)"),
        ),
    ),
    RulePatternDefinition(
        indicator_code="FAKE_LOAN_APPROVAL_FEE",
        category="fake_approval",
        severity="high",
        weight=30,
        explanation="Message combines instant or guaranteed big-loan approval claims with urgency or unverified payout promises.",
        patterns=(
            re.compile(r"\b(?:pre-?approved|guaranteed\s+approval|instant\s+loan|approved\s+without\s+(?:cibil|documents|paperwork)|100%\s*approval)\b", re.I),
            re.compile(r"\b(?:loan\s*approve\s*aagiduchu|kadan\s*approve|samdiyom|bina\s*cibil|bina\s*kagaz)\b", re.I),
            re.compile(r"(உடனடி\s*கடன்|ஆவணம்\s*இல்லாமல்|உறுதியான\s*அனுமதி|बिना\s*दस्तावेज़|पक्का\s*लोन)"),
        ),
    ),
    RulePatternDefinition(
        indicator_code="ACCOUNT_SUSPENSION_THREAT",
        category="coercion",
        severity="high",
        weight=28,
        explanation="Message threatens immediate bank account blocking or suspension to pressure rapid compliance.",
        patterns=(
            re.compile(r"\b(?:account\s+(?:will\s+be\s+)?(?:blocked|suspended|frozen|deactivated)|bank\s+will\s+suspend)\b", re.I),
            re.compile(r"\b(?:account\s*block\s*aagum|khata\s*band)\b", re.I),
            re.compile(r"(கணக்கு\s*தடை|கணக்கு\s*முடக்கப்படும்|खाता\s*बंद)"),
        ),
    ),
    RulePatternDefinition(
        indicator_code="KYC_UPDATE_REQUEST",
        category="identity_harvesting",
        severity="medium",
        weight=22,
        explanation="Message pressures you to update KYC, Aadhaar, or PAN details urgently outside official channels.",
        patterns=(
            re.compile(r"\b(?:kyc\s+(?:expired|update|pending|suspended|blocked)|update\s+(?:your\s+)?(?:pan|aadhaar|aadhar|kyc))\b", re.I),
            re.compile(r"(கேஒய்சி|ஆதார்\s*புதுப்பி|பான்\s*அப்டேட்|केवाईसी\s*अपडेट)"),
        ),
    ),
    RulePatternDefinition(
        indicator_code="CREDENTIAL_HARVESTING_REQUEST",
        category="identity_theft",
        severity="high",
        weight=28,
        explanation="Message requests sensitive identity documents or card/bank details over chat or unverified links.",
        patterns=(
            re.compile(r"\b(?:send|share|upload|submit)\s+(?:your\s+)?(?:aadhaar|aadhar|pan\s*card|bank\s*statement|card\s*number|bank\s*details|selfie)\b", re.I),
            re.compile(r"\b(?:aadhaar\s*anup|pan\s*anup|details\s*anuppunga)\b", re.I),
            re.compile(r"(ஆதார்|பான்\s*கார்டு|வங்கி\s*விவரம்).{0,25}(அனுப்ப|பகிர)"),
        ),
    ),
    RulePatternDefinition(
        indicator_code="URGENT_PAYMENT_REQUEST",
        category="urgency",
        severity="medium",
        weight=18,
        explanation="Message applies artificial time pressure such as 'immediately' or 'within 1 hour' to discourage verification.",
        patterns=(
            re.compile(r"\b(?:pay\s+immediately|act\s+now|within\s+\d+\s*(?:min|mins|minutes|hour|hours)|last\s+chance\s+today|urgent\s+payment)\b", re.I),
            re.compile(r"\b(?:udane|ippove|turant)\b", re.I),
            re.compile(r"(உடனே|தாமதிக்காமல்|तुरंत)"),
        ),
    ),
    RulePatternDefinition(
        indicator_code="BANKING_IMPERSONATION",
        category="impersonation",
        severity="high",
        weight=25,
        explanation="Message claims to be an official RBI, government scheme, or bank representative alongside unverified directives.",
        patterns=(
            re.compile(r"\b(?:official\s+rbi\s+notice|reserve\s+bank\s+approved|rbi\s+loan\s+department|pm\s+mudra\s+instant\s+fee|govt\s+subsidized\s+claim)\b", re.I),
            re.compile(r"(ஆர்பிஐ\s*அதிகாரி|அரசு\s*திட்ட\s*கட்டணம்|आरबीआई\s*सूचना)"),
        ),
    ),
    RulePatternDefinition(
        indicator_code="UNEXPECTED_REWARD_LURE",
        category="spam_lure",
        severity="medium",
        weight=15,
        explanation="Message promotes unsolicited cashback, lottery reward, or zero-interest bonus offers.",
        patterns=(
            re.compile(r"\b(?:claim\s+your\s+reward|won\s+(?:₹|rs\.?|inr)\s*\d+|receive\s+cashback|zero\s+interest\s+bonus)\b", re.I),
        ),
    ),
    RulePatternDefinition(
        indicator_code="SUSPICIOUS_SENDER_PATTERN",
        category="sender_metadata",
        severity="low",
        weight=12,
        explanation="Message carries a numeric mobile prefix or unverified sender tag asking for payment or credentials.",
        patterns=(
            re.compile(r"(?:^|\s)(?:from|sender)\s*:\s*\+?\d{10,13}\b", re.I),
            re.compile(r"(?:whatsapp|telegram)\s*(?:us|on|at)\s*\+?\d{8,13}\b", re.I),
        ),
    ),
)

_RISKY_SEMANTIC_CATEGORIES: Set[str] = {
    "scam",
    "phishing",
    "spam",
    "advance_fee",
    "fake_approval",
    "otp_harvesting",
    "identity_theft",
    "impersonation",
    "phishing_link",
    "suspicious_ad",
}


def run_rule_based_indicators(message: str) -> List[Dict[str, Any]]:
    """Run deterministic rule checks and deduplicate matched indicator codes."""
    matched: List[Dict[str, Any]] = []
    for rule in RULE_DEFINITIONS:
        for pat in rule.patterns:
            m = pat.search(message)
            if m:
                matched.append(
                    {
                        "indicator_code": rule.indicator_code,
                        "category": rule.category,
                        "severity": rule.severity,
                        "weight": rule.weight,
                        "explanation": rule.explanation,
                        "evidence_reference": m.group(0).strip()[:80],
                    }
                )
                break
    return matched


class AiRiskEngine:
    """Unified multi-signal AI fraud risk orchestration engine."""

    def __init__(
        self,
        *,
        config: Optional[AiRiskConfig] = None,
        embedding_service: Optional[BGEEmbeddingService] = None,
        classifier_service: Optional[SmsClassifierService] = None,
        semantic_search_service: Optional[SemanticSearchService] = None,
        url_analyzer: Optional[Callable[[str], Dict[str, Any]]] = None,
    ) -> None:
        self.config = config or AiRiskConfig()
        self.embedding_service = embedding_service or get_embedding_service()
        self.classifier_service = classifier_service or get_classifier_service()
        self.semantic_search_service = semantic_search_service or get_semantic_search_service()
        self.url_analyzer = url_analyzer or analyze_message_urls

    def get_health(self) -> Dict[str, Any]:
        """Inspect readiness across all signal components safely without leaking internals."""
        available: List[str] = []
        unavailable: List[str] = []

        # Embedding service check
        try:
            bge_loaded = bool(self.embedding_service and self.embedding_service.is_loaded)
            if self.embedding_service is not None:
                available.append("bge_embeddings")
            else:
                unavailable.append("bge_embeddings")
        except Exception:
            bge_loaded = False
            unavailable.append("bge_embeddings")

        # Classifier check
        clf_status = "unavailable"
        try:
            st = self.classifier_service.get_model_status()
            clf_status = str(st.get("status", "unavailable"))
            if clf_status in {"ready", "unloaded"}:
                available.append("sklearn_classifier")
            else:
                unavailable.append("sklearn_classifier")
        except Exception:
            unavailable.append("sklearn_classifier")

        # Semantic DB check (non-blocking config check)
        try:
            db_ready = bool(self.semantic_search_service and self.semantic_search_service.db.is_configured)
            if db_ready:
                available.append("pgvector_semantic_search")
            else:
                unavailable.append("pgvector_semantic_search")
        except Exception:
            db_ready = False
            unavailable.append("pgvector_semantic_search")

        # Local URL engine + rule engine are always local & stateless
        available.append("url_security")
        available.append("rule_engine")

        status = "ready" if "sklearn_classifier" in available and "url_security" in available else "degraded"
        return {
            "status": status,
            "bge_loaded": bge_loaded,
            "classifier_status": clf_status,
            "pgvector_configured": db_ready,
            "available_components": available,
            "unavailable_components": unavailable,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def _compute_fusion_assessment(
        self,
        *,
        classifier_result: Optional[Dict[str, Any]],
        semantic_matches: List[Dict[str, Any]],
        semantic_available: bool,
        url_report: Optional[Dict[str, Any]],
        rule_hits: List[Dict[str, Any]],
        unavailable_components: List[str],
    ) -> Tuple[float, RiskCategoryLabel, List[Dict[str, Any]]]:
        """Fuse heterogeneous signals deterministically without blind averaging."""
        reasons: List[Dict[str, Any]] = []
        seen_codes: Set[str] = set()

        def add_reason(
            *,
            code: str,
            category: str,
            severity: ReasonSeverity,
            explanation: str,
            source_component: str,
            evidence_reference: Optional[str] = None,
        ) -> None:
            if code in seen_codes:
                return
            seen_codes.add(code)
            reasons.append(
                {
                    "indicator_code": code,
                    "category": category,
                    "severity": severity,
                    "explanation": explanation,
                    "source_component": source_component,
                    "evidence_reference": evidence_reference,
                }
            )

        # 1. Classifier normalized severity contribution S_clf in [0, 100]
        s_clf: Optional[float] = None
        clf_predicted: Optional[str] = None
        if classifier_result is not None:
            probs = classifier_result.get("probabilities", {})
            p_scam = float(probs.get("Scam", 0.0))
            p_phish = float(probs.get("Phishing", 0.0))
            p_spam = float(probs.get("Spam", 0.0))
            s_clf = max(0.0, min(100.0, 100.0 * (p_scam + p_phish + 0.65 * p_spam)))
            clf_predicted = str(classifier_result.get("predicted_category"))
            clf_conf = float(classifier_result.get("confidence", 0.0))

            if clf_predicted == "Scam":
                add_reason(
                    code="CLASSIFIER_SCAM_PREDICTION",
                    category="classification",
                    severity="high",
                    explanation=f"Scikit-learn SMS classifier predicted 'Scam' (calibrated confidence {round(clf_conf * 100, 1)}%).",
                    source_component="sklearn_classifier",
                    evidence_reference=clf_predicted,
                )
            elif clf_predicted == "Phishing":
                add_reason(
                    code="CLASSIFIER_PHISHING_PREDICTION",
                    category="classification",
                    severity="high",
                    explanation=f"Scikit-learn SMS classifier predicted 'Phishing' (calibrated confidence {round(clf_conf * 100, 1)}%).",
                    source_component="sklearn_classifier",
                    evidence_reference=clf_predicted,
                )
            elif clf_predicted == "Spam":
                add_reason(
                    code="CLASSIFIER_SPAM_PREDICTION",
                    category="classification",
                    severity="medium",
                    explanation=f"Scikit-learn SMS classifier predicted 'Spam' (calibrated confidence {round(clf_conf * 100, 1)}%).",
                    source_component="sklearn_classifier",
                    evidence_reference=clf_predicted,
                )

        # 2. pgvector Semantic similarity contribution S_sem in [0, 100] (NEVER invent matches)
        s_sem: Optional[float] = None
        if semantic_available and semantic_matches:
            best_weighted_sim = 0.0
            best_match: Optional[Dict[str, Any]] = None
            for match in semantic_matches:
                sim = max(0.0, min(1.0, float(match.get("similarity_score", 0.0))))
                cat = str(match.get("message_category") or "").strip().lower()
                if cat in {"legitimate", "no_clear_indicators"}:
                    cat_factor = 0.0
                elif cat in _RISKY_SEMANTIC_CATEGORIES:
                    cat_factor = 0.65 if cat in {"spam", "suspicious_ad"} else 1.0
                else:
                    cat_factor = 0.5
                weighted_score = 100.0 * sim * cat_factor
                if weighted_score >= best_weighted_sim:
                    best_weighted_sim = weighted_score
                    best_match = match

            s_sem = min(100.0, best_weighted_sim)
            if best_match is not None and s_sem > 0.0:
                sim_val = float(best_match.get("similarity_score", 0.0))
                add_reason(
                    code="SEMANTIC_SIMILARITY_MATCH",
                    category="semantic_search",
                    severity="high" if sim_val >= 0.80 else "medium",
                    explanation=(
                        f"Matched historical message reference '{best_match.get('message_id')}' "
                        f"({best_match.get('message_category') or 'unlabeled'}) with cosine similarity {sim_val:.2f}."
                    ),
                    source_component="pgvector_semantic_search",
                    evidence_reference=str(best_match.get("message_id")),
                )

        # 3. URL heuristic contribution S_url in [0, 100]
        s_url: Optional[float] = None
        url_has_brand_impersonation = False
        url_has_unsafe_or_critical = False
        if url_report is not None:
            urls_found = int(url_report.get("urls_found", 0))
            if urls_found > 0:
                s_url = float(url_report.get("overall_risk_score", 0))
                for u_res in url_report.get("url_results", []):
                    for ind in u_res.get("indicators", []):
                        raw_code = str(ind.get("code", "URL_WARNING"))
                        if raw_code in {"BRAND_IMPERSONATION", "BRAND_TYPOSQUATTING"}:
                            url_has_brand_impersonation = True
                            mapped_code = "URL_BRAND_IMPERSONATION"
                        elif raw_code == "UNSAFE_URL_SCHEME":
                            url_has_unsafe_or_critical = True
                            mapped_code = "UNSAFE_URL_SCHEME"
                        elif raw_code == "URL_SHORTENER":
                            mapped_code = "URL_SHORTENER_DETECTED"
                        elif raw_code in {"IP_ADDRESS_HOST", "UNICODE_HOMOGRAPH"}:
                            mapped_code = f"URL_{raw_code}"
                        else:
                            mapped_code = raw_code

                        add_reason(
                            code=mapped_code,
                            category=str(ind.get("category", "url_security")),
                            severity=ind.get("severity", "medium"),
                            explanation=str(ind.get("message", "")),
                            source_component="url_security",
                            evidence_reference=str(u_res.get("normalized_url") or u_res.get("raw_url")),
                        )
                if s_url >= 50.0:
                    url_has_unsafe_or_critical = url_has_unsafe_or_critical or (s_url >= 75.0)
                    add_reason(
                        code="PHISHING_URL_DETECTED",
                        category="phishing_url",
                        severity="critical" if s_url >= 75.0 else "high",
                        explanation=f"URL inspection produced high-risk heuristic score ({int(s_url)}/100).",
                        source_component="url_security",
                        evidence_reference=f"{urls_found} url(s)",
                    )

        # 4. Rule-based contribution S_rule in [0, 100] (dedup against URL brand signal)
        rule_weight_sum = 0
        has_critical_credential_or_fee_rule = False
        for hit in rule_hits:
            code = hit["indicator_code"]
            if code == "BANKING_IMPERSONATION" and url_has_brand_impersonation:
                # Avoid double-counting identical impersonation signal from URL + text
                continue
            if code in {"OTP_HARVESTING_REQUEST", "ADVANCE_PAYMENT_REQUEST"}:
                has_critical_credential_or_fee_rule = True
            rule_weight_sum += int(hit["weight"])
            add_reason(
                code=code,
                category=hit["category"],
                severity=hit["severity"],
                explanation=hit["explanation"],
                source_component="rule_engine",
                evidence_reference=hit.get("evidence_reference"),
            )
        s_rule = float(min(100, rule_weight_sum))

        # 5. Deterministic Non-Averaging Risk Fusion
        weighted_parts: List[Tuple[float, float]] = []
        if s_clf is not None:
            weighted_parts.append((self.config.weight_classifier, s_clf))
        if s_url is not None:
            weighted_parts.append((self.config.weight_url, s_url))
        if s_sem is not None and s_sem > 0.0:
            weighted_parts.append((self.config.weight_semantic, s_sem))
        weighted_parts.append((self.config.weight_rules, s_rule))

        total_weight = sum(w for w, _ in weighted_parts) or 1.0
        base_score = sum(w * val for w, val in weighted_parts) / total_weight

        # Corroboration across distinct signal families (>= 45 each)
        strong_signals = sum(
            1
            for val in (s_clf, s_url, s_sem, s_rule)
            if val is not None and val >= 45.0
        )
        corroboration_bonus = 14.0 if strong_signals >= 3 else (8.0 if strong_signals >= 2 else 0.0)

        # Severe threat floors prevent classifier 'Legitimate' bias from hiding real threats
        floor_score = 0.0
        if url_has_unsafe_or_critical or (s_url is not None and s_url >= 75.0) or s_rule >= 75.0:
            floor_score = max(floor_score, 78.0)
        elif (s_url is not None and s_url >= 50.0) or has_critical_credential_or_fee_rule or s_rule >= 45.0:
            floor_score = max(floor_score, 58.0)
        elif s_clf is not None and clf_predicted in {"Scam", "Phishing"} and s_clf >= 60.0:
            floor_score = max(floor_score, 55.0)

        # If critical local components are unavailable AND no positive warnings exist, disallow "Safe"
        critical_core = {"sklearn_classifier", "url_security"}
        core_failed = bool(critical_core & set(unavailable_components))

        fused_score = round(min(100.0, max(base_score + corroboration_bonus, floor_score)), 2)

        if fused_score >= self.config.threshold_critical:
            risk_cat: RiskCategoryLabel = "Critical Risk"
        elif fused_score >= self.config.threshold_high:
            risk_cat = "High Risk"
        elif fused_score >= self.config.threshold_medium:
            risk_cat = "Medium Risk"
        elif fused_score >= self.config.threshold_low:
            risk_cat = "Low Risk"
        else:
            if core_failed or len(reasons) > 0:
                risk_cat = "Low Risk"
                if fused_score < self.config.threshold_low and core_failed:
                    fused_score = self.config.threshold_low
            else:
                risk_cat = "Safe"

        if unavailable_components:
            add_reason(
                code="PARTIAL_COMPONENT_UNAVAILABLE",
                category="system_status",
                severity="medium" if core_failed else "low",
                explanation=(
                    f"Partial analysis completed; unavailable components: {', '.join(unavailable_components)}."
                ),
                source_component="ai_risk_engine",
                evidence_reference=None,
            )

        return fused_score, risk_cat, reasons

    def analyze_message(
        self,
        message: Optional[str],
        *,
        user_id: Optional[str] = None,
        include_semantic_search: bool = True,
    ) -> Dict[str, Any]:
        """Run the full 6-step fraud assessment pipeline without persisting raw SMS text."""
        try:
            cleaned = preprocess_classifier_text(message)
        except ValueError as exc:
            raise RiskEngineInputError(str(exc)) from exc

        available: List[str] = []
        unavailable: List[str] = []
        model_versions: Dict[str, str] = {"ai_risk_engine": "v1.0.0"}

        # STEP 2: BGE Embedding (reused once if semantic search runs)
        query_vec: Optional[List[float]] = None
        try:
            query_vec = self.embedding_service.generate_embedding(cleaned, is_query=True)
            if not validate_embedding(query_vec, require_normalized=True):
                raise EmbeddingModelUnavailableError("Invalid BGE embedding vector.")
            available.append("bge_embeddings")
            model_versions["bge_embeddings"] = self.embedding_service.model_id
        except Exception as exc:
            logger.warning("AI Risk Engine: BGE embedding unavailable (%s).", exc)
            unavailable.append("bge_embeddings")
            query_vec = None

        # STEP 3: Scikit-learn Classifier
        classifier_result: Optional[Dict[str, Any]] = None
        try:
            classifier_result = self.classifier_service.predict_message(cleaned)
            available.append("sklearn_classifier")
            model_versions["sklearn_classifier"] = str(
                classifier_result.get("model_version", "unknown")
            )
        except ClassifierModelUnavailableError as exc:
            logger.warning("AI Risk Engine: Classifier unavailable (%s).", exc)
            unavailable.append("sklearn_classifier")
        except Exception as exc:
            logger.warning("AI Risk Engine: Classifier execution error (%s).", exc)
            unavailable.append("sklearn_classifier")

        # STEP 4: pgvector Semantic Search (strictly user-scoped; degrades gracefully)
        semantic_matches: List[Dict[str, Any]] = []
        semantic_available = False
        if include_semantic_search and user_id and query_vec is not None:
            try:
                semantic_matches = self.semantic_search_service.search_similar_messages(
                    user_id=user_id,
                    query_embedding=query_vec,
                    limit=self.config.semantic_top_k,
                    min_similarity=self.config.semantic_min_similarity,
                )
                semantic_available = True
                available.append("pgvector_semantic_search")
                model_versions["pgvector_semantic_search"] = "vector(384)"
            except VectorDatabaseUnavailableError as exc:
                logger.warning("AI Risk Engine: pgvector DB unavailable (%s).", exc)
                unavailable.append("pgvector_semantic_search")
            except Exception as exc:
                logger.warning("AI Risk Engine: Semantic search error (%s).", exc)
                unavailable.append("pgvector_semantic_search")
        else:
            unavailable.append("pgvector_semantic_search")

        # STEP 5: URL & Phishing Analysis (zero-navigation local analysis)
        url_report: Optional[Dict[str, Any]] = None
        try:
            url_report = self.url_analyzer(cleaned)
            available.append("url_security")
            model_versions["url_security"] = "v1.0.0"
        except Exception as exc:
            logger.warning("AI Risk Engine: URL analysis failed (%s).", exc)
            unavailable.append("url_security")

        # STEP 6: Rule-Based Indicators
        rule_hits = run_rule_based_indicators(cleaned)
        available.append("rule_engine")
        model_versions["rule_engine"] = "v1.0.0"

        # STEP 7: Determine overall analysis status
        core_detection_engines = {"sklearn_classifier", "url_security", "bge_embeddings"}
        if not (core_detection_engines & set(available)) and not semantic_available:
            analysis_status: AnalysisStatusLabel = "unavailable"
        elif not unavailable:
            analysis_status = "complete"
        else:
            analysis_status = "partial"

        risk_score, risk_category, reasons = self._compute_fusion_assessment(
            classifier_result=classifier_result,
            semantic_matches=semantic_matches,
            semantic_available=semantic_available,
            url_report=url_report,
            rule_hits=rule_hits,
            unavailable_components=unavailable,
        )

        # Sanitize detected URL summaries (no internal details, no clickable fetch)
        detected_urls_summary: List[Dict[str, Any]] = []
        if url_report:
            for item in url_report.get("url_results", []):
                detected_urls_summary.append(
                    {
                        "raw_url": item.get("raw_url"),
                        "normalized_url": item.get("normalized_url"),
                        "status": item.get("status"),
                        "risk_score": item.get("risk_score"),
                        "risk_level": item.get("risk_level"),
                        "indicator_codes": [i.get("code") for i in item.get("indicators", [])],
                    }
                )

        max_sim = max(
            (float(m.get("similarity_score", 0.0)) for m in semantic_matches),
            default=None,
        )

        return {
            "analysis_id": f"AIR-{uuid.uuid4().hex[:10].upper()}",
            "risk_score": risk_score,
            "risk_category": risk_category,
            "predicted_category": classifier_result.get("predicted_category") if classifier_result else None,
            "classifier_confidence": classifier_result.get("confidence") if classifier_result else None,
            "classifier_probabilities": classifier_result.get("probabilities") if classifier_result else None,
            "semantic_similarity": round(max_sim, 6) if max_sim is not None else None,
            "similar_message_count": len(semantic_matches),
            "url_risk_score": url_report.get("overall_risk_score") if url_report else None,
            "rule_based_indicators": [h["indicator_code"] for h in rule_hits],
            "detected_urls": detected_urls_summary,
            "detection_reasons": reasons,
            "analysis_status": analysis_status,
            "available_components": available,
            "unavailable_components": unavailable,
            "model_versions": model_versions,
            "analysis_timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def analyze_batch(
        self,
        messages: Optional[Sequence[Optional[str]]],
        *,
        user_id: Optional[str] = None,
        include_semantic_search: bool = True,
    ) -> List[Dict[str, Any]]:
        """Analyze a bounded batch of SMS messages safely."""
        if messages is None or isinstance(messages, (str, bytes)):
            raise RiskEngineInputError("messages must be a non-empty list of SMS strings.")
        items = list(messages)
        if not items:
            raise RiskEngineInputError("messages batch must not be empty.")
        if len(items) > self.config.max_batch_size:
            raise RiskEngineInputError(
                f"Batch size {len(items)} exceeds maximum limit of {self.config.max_batch_size}."
            )

        # Validate all messages upfront so invalid items fail cleanly
        for idx, msg in enumerate(items):
            try:
                preprocess_classifier_text(msg)
            except ValueError as exc:
                raise RiskEngineInputError(f"Item at index {idx}: {exc}") from exc

        return [
            self.analyze_message(
                msg,
                user_id=user_id,
                include_semantic_search=include_semantic_search,
            )
            for msg in items
        ]


_engine_lock = threading.Lock()
_singleton_engine: Optional[AiRiskEngine] = None


def get_ai_risk_engine() -> AiRiskEngine:
    global _singleton_engine
    if _singleton_engine is not None:
        return _singleton_engine
    with _engine_lock:
        if _singleton_engine is None:
            _singleton_engine = AiRiskEngine()
        return _singleton_engine


def reset_ai_risk_engine() -> None:
    global _singleton_engine
    with _engine_lock:
        _singleton_engine = None


__all__ = [
    "AiRiskConfig",
    "AiRiskEngine",
    "AnalysisStatusLabel",
    "RULE_DEFINITIONS",
    "RiskCategoryLabel",
    "RiskEngineError",
    "RiskEngineInputError",
    "get_ai_risk_engine",
    "reset_ai_risk_engine",
    "run_rule_based_indicators",
]
