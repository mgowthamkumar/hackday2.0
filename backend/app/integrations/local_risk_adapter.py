"""Isolated AI Risk Engine & Explainability adapter for LoanShield AI Phase 5.

Connects the FastAPI backend directly to Member 2's existing AI stack:
- AiRiskEngine (BGE embeddings, Scikit-learn classifier, pgvector search, URL security, rules)
- AiExplainabilityService (non-technical EN/TA explanations and partial-coverage notices)

Honesty & Privacy Guarantees:
- Never trains or invents a duplicate classifier.
- Never presents the 0-100 composite risk score as a calibrated statistical probability.
- When AI inference fails or core detection engines are unavailable, returns
  ``PENDING_ANALYSIS`` (never automatically ``SAFE``) and logs error class without raw SMS text.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Optional

from backend.app.core.exceptions import AIServiceUnavailableError
from backend.app.integrations.ai_client import AnalysisResult

if TYPE_CHECKING:
    from backend.services.ai_explainability_service import AiExplainabilityService
    from backend.services.ai_risk_engine import AiRiskEngine

logger = logging.getLogger("loanshield.api.local_risk_adapter")


@dataclass(frozen=True)
class LocalRiskAssessment:
    """Normalized Phase 5 assessment mapped from Member 2's AI engines."""

    classification: str  # SAFE | SUSPICIOUS | SPAM | PENDING_ANALYSIS
    scan_classification: str  # legitimate | suspicious | spam | scam (for existing scan_results table)
    decision: str  # allow | review | quarantine
    risk_score: int
    confidence: float
    classifier_confidence: Optional[float]
    classifier_probabilities: Optional[dict[str, float]]
    score_is_calibrated_probability: bool
    detection_reasons: list[str]
    explanation_summary: str
    recommended_actions: list[str]
    detected_urls: list[dict[str, Any]]
    model_version: str
    analysis_status: str  # complete | partial | unavailable | failed
    available_components: list[str]
    unavailable_components: list[str]
    limitation_statement: Optional[str] = None
    ai_failure_reason: Optional[str] = None
    extra_versions: dict[str, str] = field(default_factory=dict)

    @property
    def is_pending(self) -> bool:
        return self.classification == "PENDING_ANALYSIS"


class LocalRiskAdapter:
    """Adapter bridging existing Member 2 AI services to Phase 5 Real Messages & AIServiceClient."""

    def __init__(
        self,
        *,
        risk_engine: Optional["AiRiskEngine"] = None,
        explainability_service: Optional["AiExplainabilityService"] = None,
        include_semantic_search: bool = False,
    ) -> None:
        self._risk_engine = risk_engine
        self._explainability_service = explainability_service
        self._include_semantic_search = include_semantic_search

    def _get_engine(self) -> AiRiskEngine:
        if self._risk_engine is not None:
            return self._risk_engine
        from backend.services.ai_risk_engine import get_ai_risk_engine

        return get_ai_risk_engine()

    def _get_explainer(self) -> AiExplainabilityService:
        if self._explainability_service is not None:
            return self._explainability_service
        from backend.services.ai_explainability_service import get_ai_explainability_service

        return get_ai_explainability_service()

    def assess_real_message(
        self,
        message: str,
        *,
        user_id: Optional[str] = None,
        language: str = "en",
        include_semantic_search: Optional[bool] = None,
    ) -> LocalRiskAssessment:
        """Analyze message transiently in memory; never logs message content or raises into SAFE."""
        use_semantic = (
            self._include_semantic_search
            if include_semantic_search is None
            else include_semantic_search
        )
        lang = "ta" if str(language).strip().lower() == "ta" else "en"

        try:
            engine = self._get_engine()
            raw = engine.analyze_message(
                message,
                user_id=user_id,
                include_semantic_search=use_semantic,
            )
        except Exception as exc:
            err_name = type(exc).__name__
            logger.warning("LocalRiskAdapter AI risk inference failed (%s).", err_name)
            return self._pending_failure_result(
                failure_reason=f"AI engine execution failed ({err_name}); message marked pending analysis.",
                analysis_status="failed",
                language=lang,
            )

        status = str(raw.get("analysis_status", "unavailable")).strip().lower()
        available = list(raw.get("available_components") or [])
        unavailable = list(raw.get("unavailable_components") or [])
        model_versions = {
            str(k): str(v) for k, v in (raw.get("model_versions") or {}).items()
        }

        if status in {"unavailable", "failed"}:
            return self._pending_failure_result(
                failure_reason=(
                    "Core AI components were unavailable during transient analysis; pending verification."
                ),
                analysis_status=status,
                available_components=available,
                unavailable_components=unavailable,
                model_versions=model_versions,
                language=lang,
            )

        # Build human-readable explanations via Member 2's AiExplainabilityService.
        explained: dict[str, Any] = {}
        try:
            explainer = self._get_explainer()
            explained = explainer.explain_assessment(raw, language=lang)
        except Exception as exc:
            logger.warning("LocalRiskAdapter explainability failed (%s).", type(exc).__name__)
            explained = {}

        fused_score = int(round(max(0.0, min(100.0, float(raw.get("risk_score", 0.0))))))
        risk_category = str(raw.get("risk_category", "Low Risk"))
        predicted_cat = raw.get("predicted_category")
        clf_conf = raw.get("classifier_confidence")
        clf_probs = raw.get("classifier_probabilities")

        reasons: list[str] = []
        for item in explained.get("main_reasons") or []:
            title = str(item.get("title") or "").strip()
            expl = str(item.get("explanation") or "").strip()
            text = f"{title}: {expl}" if title and expl else (title or expl)
            if text and text not in reasons:
                reasons.append(text)
        if not reasons:
            for item in raw.get("detection_reasons") or []:
                if item.get("indicator_code") == "PARTIAL_COMPONENT_UNAVAILABLE":
                    continue
                expl = str(item.get("explanation") or "").strip()
                if expl and expl not in reasons:
                    reasons.append(expl)
        reasons = reasons[:25]

        classification, scan_cls, decision = self._map_categories(
            risk_category=risk_category,
            predicted_category=predicted_cat,
            fused_score=fused_score,
            analysis_status=status,
            unavailable_components=unavailable,
            has_reasons=bool(reasons),
        )

        # Do not claim calibrated confidence when classifier did not supply a probability.
        model_confidence = float(clf_conf) if isinstance(clf_conf, (int, float)) else 0.0
        model_confidence = max(0.0, min(1.0, model_confidence))
        model_version = model_versions.get("sklearn_classifier") or model_versions.get("ai_risk_engine") or "ai-risk-engine-v1"

        summary = str(explained.get("summary") or "").strip()
        if not summary:
            summary = (
                f"Classification: {classification} (heuristic risk score {fused_score}/100)."
                if classification != "PENDING_ANALYSIS"
                else "Automated checks were incomplete; message remains pending analysis."
            )

        actions = [str(a) for a in (explained.get("recommended_actions") or []) if str(a).strip()]
        if not actions:
            actions = ["Verify lender identity through official bank channels before sharing details or paying money."]

        return LocalRiskAssessment(
            classification=classification,
            scan_classification=scan_cls,
            decision=decision,
            risk_score=fused_score,
            confidence=model_confidence,
            classifier_confidence=float(clf_conf) if isinstance(clf_conf, (int, float)) else None,
            classifier_probabilities=(
                {str(k): float(v) for k, v in clf_probs.items()}
                if isinstance(clf_probs, dict)
                else None
            ),
            score_is_calibrated_probability=False,
            detection_reasons=reasons,
            explanation_summary=summary,
            recommended_actions=actions,
            detected_urls=list(raw.get("detected_urls") or []),
            model_version=str(model_version)[:64],
            analysis_status=status,
            available_components=available,
            unavailable_components=unavailable,
            limitation_statement=explained.get("limitation_statement"),
            ai_failure_reason=None,
            extra_versions=model_versions,
        )

    async def analyze_message(self, message: str, metadata: dict[str, Any]) -> AnalysisResult:
        """AIServiceClient-compatible async method for optional direct Member 1 endpoint wiring."""
        user_id = metadata.get("user_id")
        assessment = self.assess_real_message(
            message,
            user_id=str(user_id) if user_id else None,
            include_semantic_search=False,
        )
        if assessment.is_pending:
            raise AIServiceUnavailableError(
                assessment.ai_failure_reason or "Local AI risk engine is unavailable.",
                code="ai_service_unavailable",
            )
        return AnalysisResult(
            classification=assessment.scan_classification,  # type: ignore[arg-type]
            confidence=assessment.confidence,
            risk_score=assessment.risk_score,
            decision=assessment.decision,  # type: ignore[arg-type]
            reasons=assessment.detection_reasons,
            model_version=assessment.model_version,
        )

    async def health_check(self) -> dict[str, Any]:
        """Verify local AI risk engine & explainability instances load cleanly."""
        try:
            engine = self._get_engine()
            probe = engine.analyze_message(
                "Sample EMI payment due alert from bank.",
                include_semantic_search=False,
            )
            return {
                "status": "healthy" if probe.get("analysis_status") != "unavailable" else "degraded",
                "configured": True,
                "mode": "local_risk_adapter",
                "available_components": probe.get("available_components", []),
            }
        except Exception as exc:
            return {
                "status": "unavailable",
                "configured": True,
                "mode": "local_risk_adapter",
                "detail": type(exc).__name__,
            }

    @staticmethod
    def _map_categories(
        *,
        risk_category: str,
        predicted_category: Optional[str],
        fused_score: int,
        analysis_status: str,
        unavailable_components: list[str],
        has_reasons: bool,
    ) -> tuple[str, str, str]:
        """Map RiskEngine outputs to (RealMessageClassification, scan_results.classification, decision)."""
        pred_norm = (predicted_category or "").strip()
        core_unavailable = bool({"sklearn_classifier", "url_security", "rule_engine"} & set(unavailable_components))

        # Never declare SAFE when core detection engines failed or were unavailable.
        if core_unavailable and fused_score < 30 and not has_reasons:
            return ("PENDING_ANALYSIS", "suspicious", "review")

        if pred_norm in {"Scam", "Phishing"} or risk_category == "Critical Risk":
            return ("SPAM", "scam", "quarantine")
        if pred_norm == "Spam" or risk_category == "High Risk" or fused_score >= 65:
            return ("SPAM", "spam", "quarantine")
        if risk_category == "Medium Risk" or fused_score >= 30:
            return ("SUSPICIOUS", "suspicious", "review")
        if risk_category == "Low Risk":
            return ("SAFE" if not core_unavailable and not has_reasons and fused_score < 10 else "SUSPICIOUS",
                    "suspicious" if (core_unavailable or has_reasons or fused_score >= 10) else "legitimate",
                    "review" if (core_unavailable or has_reasons or fused_score >= 10) else "allow")
        if risk_category == "Safe" and analysis_status in {"complete", "partial"} and not core_unavailable:
            return ("SAFE", "legitimate", "allow")

        return ("PENDING_ANALYSIS", "suspicious", "review")

    @staticmethod
    def _pending_failure_result(
        *,
        failure_reason: str,
        analysis_status: str,
        available_components: Optional[list[str]] = None,
        unavailable_components: Optional[list[str]] = None,
        model_versions: Optional[dict[str, str]] = None,
        language: str = "en",
    ) -> LocalRiskAssessment:
        summary = (
            "தானியங்கி ஆய்வு தோல்வியடைந்ததால் செய்தி நிலுவையில் உள்ளது; பாதுகாப்பானதாகக் கருதாதீர்கள்."
            if language == "ta"
            else "Automated AI analysis failed or was unavailable; message stays pending verification and is not marked safe."
        )
        return LocalRiskAssessment(
            classification="PENDING_ANALYSIS",
            scan_classification="suspicious",
            decision="review",
            risk_score=0,
            confidence=0.0,
            classifier_confidence=None,
            classifier_probabilities=None,
            score_is_calibrated_probability=False,
            detection_reasons=["Automated AI analysis unavailable; awaiting retry."],
            explanation_summary=summary,
            recommended_actions=[
                "Treat this message cautiously and verify with your official bank app before acting."
            ],
            detected_urls=[],
            model_version="pending",
            analysis_status=analysis_status,
            available_components=available_components or [],
            unavailable_components=unavailable_components or ["ai_risk_engine"],
            limitation_statement=failure_reason,
            ai_failure_reason=failure_reason,
            extra_versions=model_versions or {},
        )
