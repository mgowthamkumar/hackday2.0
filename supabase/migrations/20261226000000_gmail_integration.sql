-- LoanShield AI — Additive Migration: Real Gmail Inbox Sync & AI Analysis
-- Depends on:
--   20261219153954_enable_extensions_and_private_helpers.sql
--   20261219154301_create_core_schema.sql
--
-- Security & Privacy Guarantees:
-- - Additive only: does NOT modify users, auth, SMS real_messages, or OTP tables.
-- - Gmail access/refresh tokens and email bodies are stored ONLY as AES-256-GCM
--   ciphertext encrypted by server-side LOANSHIELD_MESSAGE_ENCRYPTION_KEY.
-- - Encryption keys are NEVER stored in PostgreSQL.
-- - Strict per-user RLS using `(select auth.uid()) = user_id` on authenticated role.
-- - Zero privileges granted to PUBLIC or anon.

-- =============================================================================
-- 1. gmail_connections (per-user encrypted Gmail OAuth tokens & sync cursor)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.gmail_connections (
  user_id uuid PRIMARY KEY REFERENCES public.users (id) ON DELETE CASCADE,
  gmail_email text,
  status text NOT NULL DEFAULT 'disconnected',
  access_token_ciphertext text,
  refresh_token_ciphertext text,
  token_expires_at timestamptz,
  scope text,
  last_synced_at timestamptz,
  last_sync_error text,
  next_page_token text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT gmail_connections_status_chk CHECK (
    status IN ('connected', 'disconnected', 'auth_expired', 'error')
  ),
  CONSTRAINT gmail_connections_email_len_chk CHECK (
    gmail_email IS NULL OR char_length(btrim(gmail_email)) BETWEEN 3 AND 254
  ),
  CONSTRAINT gmail_connections_error_len_chk CHECK (
    last_sync_error IS NULL OR char_length(last_sync_error) <= 400
  ),
  CONSTRAINT gmail_connections_scope_len_chk CHECK (
    scope IS NULL OR char_length(scope) <= 500
  ),
  CONSTRAINT gmail_connections_page_token_len_chk CHECK (
    next_page_token IS NULL OR char_length(next_page_token) <= 500
  )
);

CREATE INDEX IF NOT EXISTS gmail_connections_status_idx
  ON public.gmail_connections (status);

DROP TRIGGER IF EXISTS trg_gmail_connections_updated_at ON public.gmail_connections;
CREATE TRIGGER trg_gmail_connections_updated_at
  BEFORE UPDATE ON public.gmail_connections
  FOR EACH ROW
  EXECUTE FUNCTION app_private.set_updated_at();

-- =============================================================================
-- 2. gmail_messages (user-scoped Gmail metadata, encrypted body & AI analysis)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.gmail_messages (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
  gmail_message_id text NOT NULL,
  thread_id text,
  sender_name text,
  sender_email text,
  sender_domain text,
  subject text,
  snippet text,
  body_ciphertext text,
  has_attachments boolean NOT NULL DEFAULT false,
  received_at timestamptz NOT NULL,
  analyzed_at timestamptz,
  classification text NOT NULL DEFAULT 'PENDING_ANALYSIS',
  risk_score integer NOT NULL DEFAULT 0,
  analysis_status text NOT NULL DEFAULT 'pending',
  detection_reasons jsonb NOT NULL DEFAULT '[]'::jsonb,
  suspicious_links jsonb NOT NULL DEFAULT '[]'::jsonb,
  suspicious_sender boolean NOT NULL DEFAULT false,
  explanation_summary text,
  recommended_actions jsonb NOT NULL DEFAULT '[]'::jsonb,
  model_version text NOT NULL DEFAULT 'pending',
  ai_failure_reason text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT gmail_messages_user_msgid_uidx UNIQUE (user_id, gmail_message_id),
  CONSTRAINT gmail_messages_msgid_len_chk CHECK (
    char_length(btrim(gmail_message_id)) BETWEEN 1 AND 128
  ),
  CONSTRAINT gmail_messages_sender_name_len_chk CHECK (
    sender_name IS NULL OR char_length(sender_name) <= 160
  ),
  CONSTRAINT gmail_messages_sender_email_len_chk CHECK (
    sender_email IS NULL OR char_length(sender_email) <= 254
  ),
  CONSTRAINT gmail_messages_sender_domain_len_chk CHECK (
    sender_domain IS NULL OR char_length(sender_domain) <= 254
  ),
  CONSTRAINT gmail_messages_subject_len_chk CHECK (
    subject IS NULL OR char_length(subject) <= 300
  ),
  CONSTRAINT gmail_messages_snippet_len_chk CHECK (
    snippet IS NULL OR char_length(snippet) <= 400
  ),
  CONSTRAINT gmail_messages_class_chk CHECK (
    classification IN ('SAFE', 'SUSPICIOUS', 'HIGH_RISK', 'SPAM', 'PENDING_ANALYSIS')
  ),
  CONSTRAINT gmail_messages_risk_score_chk CHECK (
    risk_score BETWEEN 0 AND 100
  ),
  CONSTRAINT gmail_messages_analysis_status_chk CHECK (
    analysis_status IN ('complete', 'partial', 'pending', 'unavailable', 'failed')
  ),
  CONSTRAINT gmail_messages_reasons_arr_chk CHECK (
    jsonb_typeof(detection_reasons) = 'array'
  ),
  CONSTRAINT gmail_messages_links_arr_chk CHECK (
    jsonb_typeof(suspicious_links) = 'array'
  ),
  CONSTRAINT gmail_messages_actions_arr_chk CHECK (
    jsonb_typeof(recommended_actions) = 'array'
  )
);

CREATE INDEX IF NOT EXISTS gmail_messages_user_received_idx
  ON public.gmail_messages (user_id, received_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS gmail_messages_user_class_idx
  ON public.gmail_messages (user_id, classification);

CREATE INDEX IF NOT EXISTS gmail_messages_user_domain_idx
  ON public.gmail_messages (user_id, sender_domain)
  WHERE sender_domain IS NOT NULL;

DROP TRIGGER IF EXISTS trg_gmail_messages_updated_at ON public.gmail_messages;
CREATE TRIGGER trg_gmail_messages_updated_at
  BEFORE UPDATE ON public.gmail_messages
  FOR EACH ROW
  EXECUTE FUNCTION app_private.set_updated_at();

-- =============================================================================
-- 3. Least-Privilege Grants & Row Level Security (RLS)
-- =============================================================================
REVOKE ALL ON TABLE
  public.gmail_connections,
  public.gmail_messages
FROM PUBLIC, anon, authenticated;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
  public.gmail_connections,
  public.gmail_messages
TO authenticated;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
  public.gmail_connections,
  public.gmail_messages
TO service_role;

ALTER TABLE public.gmail_connections ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.gmail_messages ENABLE ROW LEVEL SECURITY;

-- Policies: gmail_connections
DROP POLICY IF EXISTS gmail_connections_select_own ON public.gmail_connections;
CREATE POLICY gmail_connections_select_own ON public.gmail_connections
  FOR SELECT TO authenticated
  USING ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS gmail_connections_insert_own ON public.gmail_connections;
CREATE POLICY gmail_connections_insert_own ON public.gmail_connections
  FOR INSERT TO authenticated
  WITH CHECK ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS gmail_connections_update_own ON public.gmail_connections;
CREATE POLICY gmail_connections_update_own ON public.gmail_connections
  FOR UPDATE TO authenticated
  USING ((select auth.uid()) = user_id)
  WITH CHECK ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS gmail_connections_delete_own ON public.gmail_connections;
CREATE POLICY gmail_connections_delete_own ON public.gmail_connections
  FOR DELETE TO authenticated
  USING ((select auth.uid()) = user_id);

-- Policies: gmail_messages
DROP POLICY IF EXISTS gmail_messages_select_own ON public.gmail_messages;
CREATE POLICY gmail_messages_select_own ON public.gmail_messages
  FOR SELECT TO authenticated
  USING ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS gmail_messages_insert_own ON public.gmail_messages;
CREATE POLICY gmail_messages_insert_own ON public.gmail_messages
  FOR INSERT TO authenticated
  WITH CHECK ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS gmail_messages_update_own ON public.gmail_messages;
CREATE POLICY gmail_messages_update_own ON public.gmail_messages
  FOR UPDATE TO authenticated
  USING ((select auth.uid()) = user_id)
  WITH CHECK ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS gmail_messages_delete_own ON public.gmail_messages;
CREATE POLICY gmail_messages_delete_own ON public.gmail_messages
  FOR DELETE TO authenticated
  USING ((select auth.uid()) = user_id);
