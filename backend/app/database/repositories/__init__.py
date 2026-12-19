"""Async SQLAlchemy repository exports."""

from backend.app.database.repositories.analytics_repository import AnalyticsRepository
from backend.app.database.repositories.base import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE_SIZE,
    decode_cursor,
    encode_cursor,
)
from backend.app.database.repositories.consent_repository import ConsentRepository
from backend.app.database.repositories.device_repository import DeviceRepository
from backend.app.database.repositories.message_repository import MessageRepository
from backend.app.database.repositories.report_repository import (
    AuditLogRepository,
    BlockedSenderRepository,
    SpamReportRepository,
    UserFeedbackRepository,
)
from backend.app.database.repositories.scan_result_repository import ScanResultRepository
from backend.app.database.repositories.user_repository import UserRepository

__all__ = [
    "AnalyticsRepository",
    "AuditLogRepository",
    "BlockedSenderRepository",
    "ConsentRepository",
    "DEFAULT_PAGE_SIZE",
    "DeviceRepository",
    "MAX_PAGE_SIZE",
    "MessageRepository",
    "ScanResultRepository",
    "SpamReportRepository",
    "UserFeedbackRepository",
    "UserRepository",
    "decode_cursor",
    "encode_cursor",
]
