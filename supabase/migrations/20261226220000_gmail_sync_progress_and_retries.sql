-- LoanShield AI — Additive Migration: Gmail Sync Progress, Auto-Analysis Status & Retry Backoff
-- Depends on:
--   20261226000000_gmail_integration.sql
--   20261226160000_gmail_categories_and_risk.sql
--
-- Safety & Privacy Guarantees:
-- - Additive only: preserves ALL existing rows in public.gmail_connections & public.gmail_messages.
-- - Preserves ALL existing RLS policies and least-privilege grants.
-- - Safe to re-run (idempotent).

ALTER TABLE public.gmail_messages
  ADD COLUMN IF NOT EXISTS analysis_attempts integer NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS next_retry_at timestamptz,
  ADD COLUMN IF NOT EXISTS last_error_code text,
  ADD COLUMN IF NOT EXISTS content_hash text;

ALTER TABLE public.gmail_messages
  DROP CONSTRAINT IF EXISTS gmail_messages_analysis_status_chk;
ALTER TABLE public.gmail_messages
  ADD CONSTRAINT gmail_messages_analysis_status_chk CHECK (
    analysis_status IN ('complete', 'partial', 'analyzing', 'pending', 'unavailable', 'failed')
  );

ALTER TABLE public.gmail_messages
  DROP CONSTRAINT IF EXISTS gmail_messages_attempts_chk;
ALTER TABLE public.gmail_messages
  ADD CONSTRAINT gmail_messages_attempts_chk CHECK (
    analysis_attempts >= 0 AND analysis_attempts <= 100
  );

ALTER TABLE public.gmail_messages
  DROP CONSTRAINT IF EXISTS gmail_messages_error_code_len_chk;
ALTER TABLE public.gmail_messages
  ADD CONSTRAINT gmail_messages_error_code_len_chk CHECK (
    last_error_code IS NULL OR char_length(last_error_code) <= 80
  );

ALTER TABLE public.gmail_messages
  DROP CONSTRAINT IF EXISTS gmail_messages_content_hash_len_chk;
ALTER TABLE public.gmail_messages
  ADD CONSTRAINT gmail_messages_content_hash_len_chk CHECK (
    content_hash IS NULL OR char_length(content_hash) <= 64
  );

CREATE INDEX IF NOT EXISTS gmail_messages_user_retry_idx
  ON public.gmail_messages (user_id, analysis_status, next_retry_at)
  WHERE analysis_status IN ('pending', 'unavailable', 'failed', 'analyzing');

ALTER TABLE public.gmail_connections
  ADD COLUMN IF NOT EXISTS last_discovered_count integer NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS last_sync_mode text;

ALTER TABLE public.gmail_connections
  DROP CONSTRAINT IF EXISTS gmail_connections_last_sync_mode_chk;
ALTER TABLE public.gmail_connections
  ADD CONSTRAINT gmail_connections_last_sync_mode_chk CHECK (
    last_sync_mode IS NULL OR last_sync_mode IN ('new', 'all', 'backfill')
  );

ALTER TABLE public.gmail_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.gmail_connections ENABLE ROW LEVEL SECURITY;
