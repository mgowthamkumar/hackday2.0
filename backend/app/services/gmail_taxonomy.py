"""Canonical 16-category Gmail classification taxonomy & security risk bands."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class GmailCategoryDef:
    key: str
    label: str
    short_label: str
    description: str
    subcategories: tuple[str, ...]
    default_security: str  # SAFE | LOW_RISK | MODERATE_RISK | HIGH_RISK | CRITICAL_RISK


DATASET_VERSION = "gmail-v1.0"

GMAIL_CATEGORIES: tuple[GmailCategoryDef, ...] = (
    GmailCategoryDef(
        key="website_login_security",
        label="Website Login & Account Activity",
        short_label="Login & Activity",
        description="Login alerts, new device sign-ins, failed logins, password changes, and account recovery.",
        subcategories=("login_alert", "new_device", "password_change", "account_recovery", "failed_login"),
        default_security="SAFE",
    ),
    GmailCategoryDef(
        key="google_security",
        label="Google Security & Verification",
        short_label="Google Security",
        description="Google account security alerts, sign-in notices, recovery updates, and device verification.",
        subcategories=("security_alert", "google_signin", "device_verification", "recovery_notice", "password_change"),
        default_security="SAFE",
    ),
    GmailCategoryDef(
        key="otp_verification",
        label="OTP & Verification Codes",
        short_label="OTP & Codes",
        description="One-time passcodes, 2FA verification codes, password reset OTPs, and transaction verification codes.",
        subcategories=("login_otp", "two_factor", "password_reset_otp", "transaction_otp", "email_verification"),
        default_security="SAFE",
    ),
    GmailCategoryDef(
        key="banking_finance",
        label="Banking & Financial Transactions",
        short_label="Banking & Finance",
        description="Bank debit/credit alerts, UPI notifications, statements, credit card alerts, loan updates, and receipts.",
        subcategories=("debit_credit", "upi_alert", "statement", "credit_card", "loan_update", "payment_receipt"),
        default_security="SAFE",
    ),
    GmailCategoryDef(
        key="shopping_ecommerce",
        label="Shopping & E-commerce",
        short_label="Shopping",
        description="Order confirmations, shipping updates, deliveries, refunds, returns, cancellations, and invoices.",
        subcategories=("order_confirmation", "shipping", "delivery", "refund", "return_request", "invoice"),
        default_security="SAFE",
    ),
    GmailCategoryDef(
        key="social_media",
        label="Social Media Notifications",
        short_label="Social Media",
        description="Followers, comments, reactions, direct messages, and social account notifications.",
        subcategories=("new_follower", "comment_reaction", "direct_message", "social_security"),
        default_security="LOW_RISK",
    ),
    GmailCategoryDef(
        key="work_professional",
        label="Work & Professional Communication",
        short_label="Work & Jobs",
        description="Job updates, interview invitations, HR emails, office correspondence, and meeting invites.",
        subcategories=("job_application", "interview", "hr_notice", "meeting", "business_correspondence"),
        default_security="SAFE",
    ),
    GmailCategoryDef(
        key="education_academic",
        label="Education & Academic Messages",
        short_label="Education",
        description="College notices, exam schedules, results, assignments, courses, and certificates.",
        subcategories=("college_notice", "exam_schedule", "exam_result", "assignment", "course_update", "certificate"),
        default_security="SAFE",
    ),
    GmailCategoryDef(
        key="travel_booking",
        label="Travel & Booking",
        short_label="Travel",
        description="Flight, train, and bus bookings, hotel reservations, boarding passes, and cancellations.",
        subcategories=("flight", "train_bus", "hotel", "boarding_pass", "cancellation"),
        default_security="SAFE",
    ),
    GmailCategoryDef(
        key="subscription_billing",
        label="Subscription & Billing",
        short_label="Subscriptions",
        description="Subscription confirmations, renewals, payment failures, free-trial reminders, and billing invoices.",
        subcategories=("renewal", "payment_failed", "trial_reminder", "membership", "billing_invoice"),
        default_security="SAFE",
    ),
    GmailCategoryDef(
        key="government_official",
        label="Government & Official Services",
        short_label="Government",
        description="Tax notices, application statuses, registrations, official documents, and public-service alerts.",
        subcategories=("tax_notice", "application_status", "official_document", "public_service"),
        default_security="SAFE",
    ),
    GmailCategoryDef(
        key="personal_general",
        label="Personal & General Communication",
        short_label="Personal",
        description="Everyday personal emails, family notes, invitations, and individual correspondence.",
        subcategories=("family", "invitation", "greeting", "general_note"),
        default_security="SAFE",
    ),
    GmailCategoryDef(
        key="promotions_marketing",
        label="Promotions & Marketing",
        short_label="Promotions",
        description="Discount offers, coupons, newsletters, product launches, and legitimate marketing campaigns.",
        subcategories=("discount", "newsletter", "coupon", "product_launch"),
        default_security="LOW_RISK",
    ),
    GmailCategoryDef(
        key="spam_unwanted",
        label="Spam & Unwanted Messages",
        short_label="Spam",
        description="Unsolicited bulk email, fake ads, misleading promotions, and repeated unwanted pitches.",
        subcategories=("bulk_spam", "fake_ad", "misleading_promo", "unsolicited_pitch"),
        default_security="MODERATE_RISK",
    ),
    GmailCategoryDef(
        key="suspicious_fraud",
        label="Suspicious & Fraudulent Messages",
        short_label="Fraud & Phishing",
        description="Phishing, fake bank/Google alerts, fake loan offers, OTP theft, impersonation, and malware lures.",
        subcategories=(
            "phishing",
            "fake_bank_alert",
            "google_impersonation",
            "fake_loan_offer",
            "otp_theft",
            "payment_fraud",
            "malware_lure",
        ),
        default_security="CRITICAL_RISK",
    ),
    GmailCategoryDef(
        key="documents_attachments",
        label="Documents & Attachments",
        short_label="Documents",
        description="Shared files, PDF reports, financial statements, receipts, invoices, and certificates attached.",
        subcategories=("pdf_document", "shared_file", "financial_statement", "report", "certificate_attachment"),
        default_security="SAFE",
    ),
)

CATEGORY_BY_KEY: dict[str, GmailCategoryDef] = {c.key: c for c in GMAIL_CATEGORIES}
CATEGORY_KEYS: tuple[str, ...] = tuple(c.key for c in GMAIL_CATEGORIES)

SECURITY_LABELS: tuple[str, ...] = (
    "SAFE",
    "LOW_RISK",
    "MODERATE_RISK",
    "SUSPICIOUS",
    "HIGH_RISK",
    "CRITICAL_RISK",
    "NEEDS_REVIEW",
    "PENDING_ANALYSIS",
)


def score_to_security_band(score: int) -> str:
    """Map 0-100 risk score strictly to the documented security band."""
    s = max(0, min(100, int(score)))
    if s <= 20:
        return "SAFE"
    if s <= 40:
        return "LOW_RISK"
    if s <= 60:
        return "MODERATE_RISK"
    if s <= 80:
        return "HIGH_RISK"
    return "CRITICAL_RISK"
