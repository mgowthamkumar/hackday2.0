-- LoanShield AI — Phase 5 Additive Migration: Real Messages, Device Sync & Encrypted Consent Storage
-- Depends on:
--   20261219153954_enable_extensions_and_private_helpers.sql
--   20261219154301_create_core_schema.sql
--   20261219154303_enable_rls_and_policies.sql
--
-- Privacy & Security Invariants:
-- - Additive only: reuses public.users, public.devices, public.consent_records,
--   public.messages, and public.scan_results via composite (id, user_id) FKs.
-- - Encryption keys are NEVER stored in PostgreSQL (only server-side env keys + key_id tag).
-- - Encrypted SMS bodies live in a dedicated RLS-protected table excluded from Realtime CDC.
-- - RLS enabled on every new table using `TO authenticated` and `(select auth.uid()) = user_id`.
-- - Zero access granted to `anon` or `PUBLIC`.

-- =============================================================================
-- 1. Extend consent_records allowed types additively (backwards-compatible)
-- =============================================================================
ALTER TABLE public.consent_records
  DROP CONSTRAINT IF EXISTS consent_records_type_chk;

ALTER TABLE public.consent_records
  ADD CONSTRAINT consent_records_type_chk CHECK (
    consent_type IN (
      'sms_processing',
      'server_ai_analysis',
      'full_sms_storage',
      'scam_reporting',
      'telemetry',
      'privacy_policy',
      'terms_of_service'
    )
  );

-- =============================================================================
-- 2. real_message_consents (separated per-user / per-device privacy controls)
--    Distinguishes:
--      a) sms_processing_consented    (on-device / workflow opt-in)
--      b) server_ai_analysis_consented (transient server AI without storing body)
--      c) full_sms_storage_consented  (explicit opt-in for encrypted body storage)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.real_message_consents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
  device_id uuid,
  sms_processing_consented boolean NOT NULL DEFAULT false,
  server_ai_analysis_consented boolean NOT NULL DEFAULT false,
  full_sms_storage_consented boolean NOT NULL DEFAULT false,
  retention_days integer NOT NULL DEFAULT 30,
  consent_version text NOT NULL DEFAULT 'v1.0',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT real_message_consents_device_owner_fk
    FOREIGN KEY (device_id, user_id)
    REFERENCES public.devices (id, user_id)
    ON DELETE CASCADE,
  CONSTRAINT real_message_consents_storage_requires_proc_chk CHECK (
    NOT full_sms_storage_consented OR sms_processing_consented
  ),
  CONSTRAINT real_message_consents_server_requires_proc_chk CHECK (
    NOT server_ai_analysis_consented OR sms_processing_consented
  ),
  CONSTRAINT real_message_consents_retention_chk CHECK (
    retention_days BETWEEN 1 AND 365
  ),
  CONSTRAINT real_message_consents_version_len_chk CHECK (
    char_length(btrim(consent_version)) BETWEEN 1 AND 32
  ),
  CONSTRAINT real_message_consents_user_device_uidx
    UNIQUE NULLS NOT DISTINCT (user_id, device_id)
);

CREATE INDEX IF NOT EXISTS real_message_consents_user_idx
  ON public.real_message_consents (user_id);

DROP TRIGGER IF EXISTS trg_real_message_consents_updated_at ON public.real_message_consents;
CREATE TRIGGER trg_real_message_consents_updated_at
  BEFORE UPDATE ON public.real_message_consents
  FOR EACH ROW
  EXECUTE FUNCTION app_private.set_updated_at();

-- =============================================================================
-- 3. device_sync_states (sync telemetry, heartbeat, errors & role status)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.device_sync_states (
  device_id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
  connection_status text NOT NULL DEFAULT 'disconnected',
  registration_status text NOT NULL DEFAULT 'active',
  default_sms_role_held boolean NOT NULL DEFAULT false,
  receive_sms_permission_granted boolean NOT NULL DEFAULT false,
  filtering_capability text NOT NULL DEFAULT 'DISABLED',
  last_synced_at timestamptz,
  last_heartbeat_at timestamptz,
  last_sync_error text,
  last_sync_error_code text,
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT device_sync_states_device_owner_fk
    FOREIGN KEY (device_id, user_id)
    REFERENCES public.devices (id, user_id)
    ON DELETE CASCADE,
  CONSTRAINT device_sync_states_connection_chk CHECK (
    connection_status IN ('disconnected', 'connected', 'auth_expired', 'sync_error', 'revoked')
  ),
  CONSTRAINT device_sync_states_registration_chk CHECK (
    registration_status IN ('pending', 'active', 'revoked')
  ),
  CONSTRAINT device_sync_states_filtering_cap_chk CHECK (
    filtering_capability IN ('DISABLED', 'DETECTION_ALERT_ONLY', 'FULL_ROLE_FILTERING')
  ),
  CONSTRAINT device_sync_states_error_len_chk CHECK (
    last_sync_error IS NULL OR char_length(last_sync_error) <= 400
  ),
  CONSTRAINT device_sync_states_error_code_len_chk CHECK (
    last_sync_error_code IS NULL OR char_length(last_sync_error_code) <= 64
  )
);

CREATE INDEX IF NOT EXISTS device_sync_states_user_updated_idx
  ON public.device_sync_states (user_id, updated_at DESC);

DROP TRIGGER IF EXISTS trg_device_sync_states_updated_at ON public.device_sync_states;
CREATE TRIGGER trg_device_sync_states_updated_at
  BEFORE UPDATE ON public.device_sync_states
  FOR EACH ROW
  EXECUTE FUNCTION app_private.set_updated_at();

-- =============================================================================
-- 4. message_filtering_states (unified triage, idempotency, quarantine state)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.message_filtering_states (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  message_id uuid NOT NULL,
  user_id uuid NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
  device_id uuid,
  latest_scan_result_id uuid,
  client_message_id text,
  sender_display text,
  classification text NOT NULL DEFAULT 'PENDING_ANALYSIS',
  risk_score integer NOT NULL DEFAULT 0,
  detection_reasons jsonb NOT NULL DEFAULT '[]'::jsonb,
  explanation_summary text,
  recommended_actions jsonb NOT NULL DEFAULT '[]'::jsonb,
  filtering_status text NOT NULL DEFAULT 'PENDING_ANALYSIS',
  actually_quarantined_on_device boolean NOT NULL DEFAULT false,
  review_status text NOT NULL DEFAULT 'unreviewed',
  analysis_status text NOT NULL DEFAULT 'pending',
  ai_failure_reason text,
  model_version text NOT NULL DEFAULT 'pending',
  part_count integer NOT NULL DEFAULT 1,
  received_at timestamptz NOT NULL,
  analyzed_at timestamptz,
  reviewed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT message_filtering_states_msg_uidx UNIQUE (message_id),
  CONSTRAINT message_filtering_states_message_owner_fk
    FOREIGN KEY (message_id, user_id)
    REFERENCES public.messages (id, user_id)
    ON DELETE CASCADE,
  CONSTRAINT message_filtering_states_device_owner_fk
    FOREIGN KEY (device_id, user_id)
    REFERENCES public.devices (id, user_id)
    ON DELETE SET NULL (device_id),
  CONSTRAINT message_filtering_states_scan_owner_fk
    FOREIGN KEY (latest_scan_result_id, user_id)
    REFERENCES public.scan_results (id, user_id)
    ON DELETE SET NULL,
  CONSTRAINT message_filtering_states_client_id_len_chk CHECK (
    client_message_id IS NULL OR char_length(btrim(client_message_id)) BETWEEN 1 AND 128
  ),
  CONSTRAINT message_filtering_states_sender_display_len_chk CHECK (
    sender_display IS NULL OR char_length(sender_display) <= 64
  ),
  CONSTRAINT message_filtering_states_class_chk CHECK (
    classification IN ('SAFE', 'SUSPICIOUS', 'SPAM', 'PENDING_ANALYSIS')
  ),
  CONSTRAINT message_filtering_states_risk_chk CHECK (
    risk_score BETWEEN 0 AND 100
  ),
  CONSTRAINT message_filtering_states_status_chk CHECK (
    filtering_status IN (
      'PENDING_ANALYSIS',
      'ALLOWED',
      'FLAGGED_SUSPICIOUS',
      'FLAGGED_SPAM',
      'QUARANTINED',
      'RELEASED_BY_USER'
    )
  ),
  CONSTRAINT message_filtering_states_quarantine_consistency_chk CHECK (
    NOT actually_quarantined_on_device OR filtering_status = 'QUARANTINED'
  ),
  CONSTRAINT message_filtering_states_review_chk CHECK (
    review_status IN ('unreviewed', 'confirmed_spam', 'marked_safe', 'released')
  ),
  CONSTRAINT message_filtering_states_analysis_status_chk CHECK (
    analysis_status IN ('complete', 'partial', 'pending', 'unavailable', 'failed')
  ),
  CONSTRAINT message_filtering_states_reasons_arr_chk CHECK (
    jsonb_typeof(detection_reasons) = 'array'
  ),
  CONSTRAINT message_filtering_states_actions_arr_chk CHECK (
    jsonb_typeof(recommended_actions) = 'array'
  ),
  CONSTRAINT message_filtering_states_part_count_chk CHECK (
    part_count >= 1
  )
);

CREATE UNIQUE INDEX IF NOT EXISTS message_filtering_states_user_client_id_uidx
  ON public.message_filtering_states (user_id, client_message_id)
  WHERE client_message_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS message_filtering_states_user_received_idx
  ON public.message_filtering_states (user_id, received_at DESC, message_id DESC);

CREATE INDEX IF NOT EXISTS message_filtering_states_user_class_idx
  ON public.message_filtering_states (user_id, classification, filtering_status);

DROP TRIGGER IF EXISTS trg_message_filtering_states_updated_at ON public.message_filtering_states;
CREATE TRIGGER trg_message_filtering_states_updated_at
  BEFORE UPDATE ON public.message_filtering_states
  FOR EACH ROW
  EXECUTE FUNCTION app_private.set_updated_at();

-- =============================================================================
-- 5. encrypted_sms_contents (opt-in encrypted original SMS storage only)
--    Keys are NEVER stored in PostgreSQL. AAD binds user_id + message_id.
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.encrypted_sms_contents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  message_id uuid NOT NULL,
  user_id uuid NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
  consent_record_id uuid,
  ciphertext text NOT NULL,
  sender_ciphertext text,
  encryption_algorithm text NOT NULL DEFAULT 'AES-256-GCM',
  key_id text NOT NULL DEFAULT 'env-v1',
  retention_expires_at timestamptz NOT NULL,
  deleted_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT encrypted_sms_contents_msg_uidx UNIQUE (message_id),
  CONSTRAINT encrypted_sms_contents_message_owner_fk
    FOREIGN KEY (message_id, user_id)
    REFERENCES public.messages (id, user_id)
    ON DELETE CASCADE,
  CONSTRAINT encrypted_sms_contents_alg_chk CHECK (
    encryption_algorithm IN ('AES-256-GCM')
  ),
  CONSTRAINT encrypted_sms_contents_key_id_chk CHECK (
    char_length(btrim(key_id)) BETWEEN 1 AND 64
  ),
  CONSTRAINT encrypted_sms_contents_ciphertext_nonempty_chk CHECK (
    char_length(btrim(ciphertext)) >= 16
  )
);

CREATE INDEX IF NOT EXISTS encrypted_sms_contents_user_expires_idx
  ON public.encrypted_sms_contents (user_id, retention_expires_at)
  WHERE deleted_at IS NULL;

DROP TRIGGER IF EXISTS trg_encrypted_sms_contents_updated_at ON public.encrypted_sms_contents;
CREATE TRIGGER trg_encrypted_sms_contents_updated_at
  BEFORE UPDATE ON public.encrypted_sms_contents
  FOR EACH ROW
  EXECUTE FUNCTION app_private.set_updated_at();

-- =============================================================================
-- 6. Least-Privilege Grants & Row Level Security (RLS)
-- =============================================================================
REVOKE ALL ON TABLE
  public.real_message_consents,
  public.device_sync_states,
  public.message_filtering_states,
  public.encrypted_sms_contents
FROM PUBLIC, anon, authenticated;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
  public.real_message_consents,
  public.device_sync_states,
  public.message_filtering_states,
  public.encrypted_sms_contents
TO authenticated;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
  public.real_message_consents,
  public.device_sync_states,
  public.message_filtering_states,
  public.encrypted_sms_contents
TO service_role;

ALTER TABLE public.real_message_consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.device_sync_states ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.message_filtering_states ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.encrypted_sms_contents ENABLE ROW LEVEL SECURITY;

-- Policies: real_message_consents
DROP POLICY IF EXISTS real_message_consents_select_own ON public.real_message_consents;
CREATE POLICY real_message_consents_select_own ON public.real_message_consents
  FOR SELECT TO authenticated
  USING ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS real_message_consents_insert_own ON public.real_message_consents;
CREATE POLICY real_message_consents_insert_own ON public.real_message_consents
  FOR INSERT TO authenticated
  WITH CHECK ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS real_message_consents_update_own ON public.real_message_consents;
CREATE POLICY real_message_consents_update_own ON public.real_message_consents
  FOR UPDATE TO authenticated
  USING ((select auth.uid()) = user_id)
  WITH CHECK ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS real_message_consents_delete_own ON public.real_message_consents;
CREATE POLICY real_message_consents_delete_own ON public.real_message_consents
  FOR DELETE TO authenticated
  USING ((select auth.uid()) = user_id);

-- Policies: device_sync_states
DROP POLICY IF EXISTS device_sync_states_select_own ON public.device_sync_states;
CREATE POLICY device_sync_states_select_own ON public.device_sync_states
  FOR SELECT TO authenticated
  USING ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS device_sync_states_insert_own ON public.device_sync_states;
CREATE POLICY device_sync_states_insert_own ON public.device_sync_states
  FOR INSERT TO authenticated
  WITH CHECK ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS device_sync_states_update_own ON public.device_sync_states;
CREATE POLICY device_sync_states_update_own ON public.device_sync_states
  FOR UPDATE TO authenticated
  USING ((select auth.uid()) = user_id)
  WITH CHECK ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS device_sync_states_delete_own ON public.device_sync_states;
CREATE POLICY device_sync_states_delete_own ON public.device_sync_states
  FOR DELETE TO authenticated
  USING ((select auth.uid()) = user_id);

-- Policies: message_filtering_states
DROP POLICY IF EXISTS message_filtering_states_select_own ON public.message_filtering_states;
CREATE POLICY message_filtering_states_select_own ON public.message_filtering_states
  FOR SELECT TO authenticated
  USING ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS message_filtering_states_insert_own ON public.message_filtering_states;
CREATE POLICY message_filtering_states_insert_own ON public.message_filtering_states
  FOR INSERT TO authenticated
  WITH CHECK ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS message_filtering_states_update_own ON public.message_filtering_states;
CREATE POLICY message_filtering_states_update_own ON public.message_filtering_states
  FOR UPDATE TO authenticated
  USING ((select auth.uid()) = user_id)
  WITH CHECK ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS message_filtering_states_delete_own ON public.message_filtering_states;
CREATE POLICY message_filtering_states_delete_own ON public.message_filtering_states
  FOR DELETE TO authenticated
  USING ((select auth.uid()) = user_id);

-- Policies: encrypted_sms_contents (user-owned ciphertext only)
DROP POLICY IF EXISTS encrypted_sms_contents_select_own ON public.encrypted_sms_contents;
CREATE POLICY encrypted_sms_contents_select_own ON public.encrypted_sms_contents
  FOR SELECT TO authenticated
  USING ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS encrypted_sms_contents_insert_own ON public.encrypted_sms_contents;
CREATE POLICY encrypted_sms_contents_insert_own ON public.encrypted_sms_contents
  FOR INSERT TO authenticated
  WITH CHECK ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS encrypted_sms_contents_update_own ON public.encrypted_sms_contents;
CREATE POLICY encrypted_sms_contents_update_own ON public.encrypted_sms_contents
  FOR UPDATE TO authenticated
  USING ((select auth.uid()) = user_id)
  WITH CHECK ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS encrypted_sms_contents_delete_own ON public.encrypted_sms_contents;
CREATE POLICY encrypted_sms_contents_delete_own ON public.encrypted_sms_contents
  FOR DELETE TO authenticated
  USING ((select auth.uid()) = user_id);

-- =============================================================================
-- 7. Supabase Realtime Preparation (state metadata ONLY; never encrypted bodies)
--    Supabase Realtime evaluates row-level SELECT policies for each subscriber
--    `(select auth.uid()) = user_id`, blocking cross-user subscriptions.
-- =============================================================================
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_publication WHERE pubname = 'supabase_realtime') THEN
    IF NOT EXISTS (
      SELECT 1 FROM pg_publication_tables
      WHERE pubname = 'supabase_realtime'
        AND schemaname = 'public'
        AND tablename = 'device_sync_states'
    ) THEN
      ALTER PUBLICATION supabase_realtime ADD TABLE public.device_sync_states;
    END IF;

    IF NOT EXISTS (
      SELECT 1 FROM pg_publication_tables
      WHERE pubname = 'supabase_realtime'
        AND schemaname = 'public'
        AND tablename = 'message_filtering_states'
    ) THEN
      ALTER PUBLICATION supabase_realtime ADD TABLE public.message_filtering_states;
    END IF;
  END IF;
END;
$$;
