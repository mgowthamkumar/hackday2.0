"""FastAPI endpoints for local URL and phishing security analysis."""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException

from backend.schemas import (
    UrlBatchAnalyzeRequest,
    UrlBatchAnalyzeResponse,
    UrlSecurityAnalyzeRequest,
    UrlSecurityAnalyzeResponse,
    UrlSecurityHealthResponse,
)
from backend.services.url_security_service import (
    DEFAULT_PROTECTED_BRANDS,
    DEFAULT_URL_SHORTENERS,
    InvalidUrlError,
    NoOpThreatIntelligenceProvider,
    analyze_message_urls,
    analyze_url,
)

logger = logging.getLogger("loanshield.url_security_router")

router = APIRouter(prefix="/api/v1/url-security", tags=["URL Security"])


@router.get("/health", response_model=UrlSecurityHealthResponse)
def url_security_health() -> UrlSecurityHealthResponse:
    """Report URL & phishing engine readiness without exposing keys or internal paths."""
    return UrlSecurityHealthResponse(
        status="ready",
        engine="local-url-phishing-detector",
        version="v1.0.0",
        external_network_required=False,
        protected_brand_count=len(DEFAULT_PROTECTED_BRANDS),
        shortener_count=len(DEFAULT_URL_SHORTENERS),
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


@router.post("/analyze", response_model=UrlSecurityAnalyzeResponse)
def analyze_url_or_message(payload: UrlSecurityAnalyzeRequest) -> UrlSecurityAnalyzeResponse:
    """Analyze a URL, an SMS message containing URLs, or both without opening any link."""
    if not payload.url and not payload.message:
        raise HTTPException(
            status_code=422,
            detail="Either 'url' or 'message' must be provided.",
        )

    provider = NoOpThreatIntelligenceProvider()
    try:
        if payload.message:
            report = analyze_message_urls(payload.message, reputation_provider=provider)
            url_items = list(report["url_results"])
            if payload.url:
                single = analyze_url(payload.url, reputation_provider=provider).__dict__
                url_items.insert(0, single)
                overall_score = max(report["overall_risk_score"], single["risk_score"])
            else:
                overall_score = report["overall_risk_score"]

            if overall_score >= 75:
                overall_level = "Critical"
            elif overall_score >= 50:
                overall_level = "High"
            elif overall_score >= 25:
                overall_level = "Medium"
            else:
                overall_level = "Low"

            return UrlSecurityAnalyzeResponse(
                urls_found=len(url_items),
                url_results=url_items,
                message_phishing_signals=report["message_phishing_signals"],
                overall_risk_score=overall_score,
                overall_risk_level=overall_level,
                score_type="heuristic_indicator_score",
                recommendations=report["recommendations"],
            )

        single = analyze_url(payload.url, reputation_provider=provider)
        return UrlSecurityAnalyzeResponse(
            urls_found=1,
            url_results=[single.__dict__],
            message_phishing_signals={"matched_groups": [], "indicators": []},
            overall_risk_score=single.risk_score,
            overall_risk_level=single.risk_level,
            score_type=single.score_type,
            recommendations=single.recommendations,
        )
    except InvalidUrlError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception:
        logger.exception("Unexpected error during URL security analysis.")
        raise HTTPException(status_code=500, detail="Failed to analyze URL.")


@router.post("/analyze/batch", response_model=UrlBatchAnalyzeResponse)
def analyze_url_batch(payload: UrlBatchAnalyzeRequest) -> UrlBatchAnalyzeResponse:
    """Batch-analyze up to 64 untrusted URLs safely without visiting them."""
    provider = NoOpThreatIntelligenceProvider()
    results = []
    for raw_url in payload.urls:
        try:
            res = analyze_url(raw_url, reputation_provider=provider)
            results.append(res.__dict__)
        except InvalidUrlError as exc:
            results.append(
                {
                    "raw_url": raw_url,
                    "normalized_url": "",
                    "status": "invalid_url",
                    "risk_score": 0,
                    "risk_level": "Low",
                    "score_type": "heuristic_indicator_score",
                    "domain_info": None,
                    "indicators": [
                        {
                            "code": exc.code,
                            "message": str(exc),
                            "severity": "low",
                            "category": "structure",
                        }
                    ],
                    "reputation": {
                        "status": "unavailable",
                        "provider": provider.name,
                        "detail": "Skipped invalid URL.",
                        "cached": False,
                    },
                    "recommendations": ["Verify that the input is a complete web address."],
                }
            )
    return UrlBatchAnalyzeResponse(results=results, count=len(results))
