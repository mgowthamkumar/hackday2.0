from .language_detector import detect_language, LanguageDetectionResult
from .normalize import normalize_for_model, normalize_tanglish, normalize_hinglish

__all__ = [
    "detect_language",
    "LanguageDetectionResult",
    "normalize_for_model",
    "normalize_tanglish",
    "normalize_hinglish",
]
