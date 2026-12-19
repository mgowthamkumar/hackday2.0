"""SQLAlchemy 2.x ORM models mirroring Supabase ``public`` schema tables."""

from backend.app.database.base import Base
from backend.app.database.models.audit_log import AuditLog
from backend.app.database.models.blocked_sender import BlockedSender
from backend.app.database.models.consent import ConsentRecord
from backend.app.database.models.device import Device
from backend.app.database.models.feedback import UserFeedback
from backend.app.database.models.message import Message
from backend.app.database.models.report import SpamReport
from backend.app.database.models.scan_result import ScanResult
from backend.app.database.models.user import User

__all__ = [
    "AuditLog",
    "Base",
    "BlockedSender",
    "ConsentRecord",
    "Device",
    "Message",
    "ScanResult",
    "SpamReport",
    "User",
    "UserFeedback",
]
