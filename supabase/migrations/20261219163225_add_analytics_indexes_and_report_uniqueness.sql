-- LoanShield AI — Migration 05: Analytics/Cursor Indexes & Spam Report Uniqueness
-- Branch: message1 | Member 1 | Implementation 04/06
-- Strategy: Supabase CLI migrations remain the single source of truth (no Alembic).
--
-- Reversible rollback SQL (run manually only if reverting this migration):
--   DROP INDEX IF EXISTS public.scan_results_user_classification_created_idx;
--   DROP INDEX IF EXISTS public.messages_user_received_id_idx;
--   DROP INDEX IF EXISTS public.spam_reports_user_msg_cat_uidx;

-- Optimizes per-user classification breakdown and daily/weekly/monthly trend queries.
CREATE INDEX IF NOT EXISTS scan_results_user_classification_created_idx
  ON public.scan_results (user_id, classification, created_at DESC);

-- Optimizes stable keyset cursor pagination ordered by (received_at DESC, id DESC).
CREATE INDEX IF NOT EXISTS messages_user_received_id_idx
  ON public.messages (user_id, received_at DESC, id DESC);

-- Enforces duplicate spam-report prevention at the PostgreSQL layer
-- (matching SmsService.create_spam_report).
CREATE UNIQUE INDEX IF NOT EXISTS spam_reports_user_msg_cat_uidx
  ON public.spam_reports (user_id, message_id, report_category);
