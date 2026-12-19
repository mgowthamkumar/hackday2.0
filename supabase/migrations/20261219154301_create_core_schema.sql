-- LoanShield AI — Migration 02: Core Relational Schema, Constraints & Indexes
-- Branch: backend-core | Member 1 | Implementation 01
--
-- Ownership integrity notes:
-- - Composite UNIQUE (id, user_id) keys on devices, messages, and scan_results
--   allow child tables to declare composite foreign keys enforcing that parent
--   and child rows belong to the EXACT SAME user at the PostgreSQL layer.
-- - No raw OTP codes or unnecessary hardware identifiers are stored.
-- - Phone authentication does NOT automatically grant SMS-processing consent.

-- =============================================================================
-- 1. users (linked 1:1 with auth.users)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.users (
  id uuid PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE,
  phone_number text,
  display_name text,
  account_status text NOT NULL DEFAULT 'active',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT users_phone_e164_chk CHECK (
    phone_number IS NULL OR phone_number ~ '^\+[1-9][0-9]{6,14}$'
  ),
  CONSTRAINT users_display_name_len_chk CHECK (
    display_name IS NULL OR char_length(btrim(display_name)) BETWEEN 1 AND 120
  ),
  CONSTRAINT users_account_status_chk CHECK (
    account_status IN ('active', 'pending_verification', 'suspended', 'deletion_requested', 'deleted')
  )
);

CREATE UNIQUE INDEX IF NOT EXISTS users_phone_number_uidx
  ON public.users (phone_number)
  WHERE phone_number IS NOT NULL;

CREATE INDEX IF NOT EXISTS users_account_status_idx
  ON public.users (account_status);

DROP TRIGGER IF EXISTS trg_users_set_updated_at ON public.users;
CREATE TRIGGER trg_users_set_updated_at
  BEFORE UPDATE ON public.users
  FOR EACH ROW
  EXECUTE FUNCTION app_private.set_updated_at();

-- =============================================================================
-- 2. devices (multiple devices per user; stores SHA-256 hash only)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.devices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
  device_name text NOT NULL,
  platform text NOT NULL,
  device_identifier_hash text NOT NULL,
  app_version text,
  is_active boolean NOT NULL DEFAULT true,
  last_seen_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT devices_id_user_uidx UNIQUE (id, user_id),
  CONSTRAINT devices_name_len_chk CHECK (char_length(btrim(device_name)) BETWEEN 1 AND 120),
  CONSTRAINT devices_platform_chk CHECK (platform IN ('android', 'web', 'ios', 'other')),
  CONSTRAINT devices_identifier_sha256_chk CHECK (device_identifier_hash ~ '^[a-f0-9]{64}$'),
  CONSTRAINT devices_app_version_len_chk CHECK (
    app_version IS NULL OR char_length(app_version) <= 40
  )
);

CREATE UNIQUE INDEX IF NOT EXISTS devices_user_active_identifier_uidx
  ON public.devices (user_id, device_identifier_hash)
  WHERE is_active = true;

CREATE INDEX IF NOT EXISTS devices_user_id_idx
  ON public.devices (user_id);

DROP TRIGGER IF EXISTS trg_devices_set_updated_at ON public.devices;
CREATE TRIGGER trg_devices_set_updated_at
  BEFORE UPDATE ON public.devices
  FOR EACH ROW
  EXECUTE FUNCTION app_private.set_updated_at();

-- =============================================================================
-- 3. consent_records (append-only explicit grant & revocation history)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.consent_records (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
  device_id uuid,
  consent_type text NOT NULL,
  consent_version text NOT NULL,
  granted boolean NOT NULL,
  granted_at timestamptz,
  revoked_at timestamptz,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT consent_records_device_owner_fk
    FOREIGN KEY (device_id, user_id)
    REFERENCES public.devices (id, user_id)
    ON DELETE SET NULL (device_id),
  CONSTRAINT consent_records_type_chk CHECK (
    consent_type IN ('sms_processing', 'scam_reporting', 'telemetry', 'privacy_policy', 'terms_of_service')
  ),
  CONSTRAINT consent_records_version_len_chk CHECK (
    char_length(btrim(consent_version)) BETWEEN 1 AND 32
  ),
  CONSTRAINT consent_records_state_timestamps_chk CHECK (
    (granted = true AND granted_at IS NOT NULL AND revoked_at IS NULL)
    OR (granted = false AND revoked_at IS NOT NULL)
  ),
  CONSTRAINT consent_records_metadata_obj_chk CHECK (jsonb_typeof(metadata) = 'object')
);

CREATE INDEX IF NOT EXISTS consent_records_user_type_created_idx
  ON public.consent_records (user_id, consent_type, created_at DESC);

CREATE INDEX IF NOT EXISTS consent_records_device_id_idx
  ON public.consent_records (device_id)
  WHERE device_id IS NOT NULL;

DROP TRIGGER IF EXISTS trg_consent_records_immutable ON public.consent_records;
CREATE TRIGGER trg_consent_records_immutable
  BEFORE UPDATE OR DELETE ON public.consent_records
  FOR EACH ROW
  EXECUTE FUNCTION app_private.prevent_consent_mutation();

-- =============================================================================
-- 4. messages (minimized SMS metadata; message_preview is nullable & <= 280 chars)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.messages (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
  device_id uuid,
  sender_hash text NOT NULL,
  message_preview text,
  received_at timestamptz NOT NULL DEFAULT now(),
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT messages_id_user_uidx UNIQUE (id, user_id),
  CONSTRAINT messages_device_owner_fk
    FOREIGN KEY (device_id, user_id)
    REFERENCES public.devices (id, user_id)
    ON DELETE SET NULL (device_id),
  CONSTRAINT messages_sender_sha256_chk CHECK (sender_hash ~ '^[a-f0-9]{64}$'),
  CONSTRAINT messages_preview_len_chk CHECK (
    message_preview IS NULL OR char_length(message_preview) <= 280
  )
);

CREATE INDEX IF NOT EXISTS messages_user_received_idx
  ON public.messages (user_id, received_at DESC);

CREATE INDEX IF NOT EXISTS messages_device_id_idx
  ON public.messages (device_id)
  WHERE device_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS messages_sender_hash_idx
  ON public.messages (user_id, sender_hash);

-- =============================================================================
-- 5. scan_results (strictly bound to message belonging to the same user)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.scan_results (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  message_id uuid NOT NULL,
  user_id uuid NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
  classification text NOT NULL,
  confidence numeric(5,4) NOT NULL,
  risk_score integer NOT NULL,
  decision text NOT NULL,
  detection_reasons jsonb NOT NULL DEFAULT '[]'::jsonb,
  model_version text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT scan_results_id_user_uidx UNIQUE (id, user_id),
  CONSTRAINT scan_results_message_owner_fk
    FOREIGN KEY (message_id, user_id)
    REFERENCES public.messages (id, user_id)
    ON DELETE CASCADE,
  CONSTRAINT scan_results_classification_chk CHECK (
    classification IN ('spam', 'legitimate', 'suspicious', 'scam')
  ),
  CONSTRAINT scan_results_confidence_chk CHECK (confidence >= 0 AND confidence <= 1),
  CONSTRAINT scan_results_risk_score_chk CHECK (risk_score >= 0 AND risk_score <= 100),
  CONSTRAINT scan_results_decision_chk CHECK (decision IN ('allow', 'review', 'quarantine')),
  CONSTRAINT scan_results_reasons_array_chk CHECK (jsonb_typeof(detection_reasons) = 'array'),
  CONSTRAINT scan_results_model_version_len_chk CHECK (
    char_length(btrim(model_version)) BETWEEN 1 AND 64
  )
);

CREATE INDEX IF NOT EXISTS scan_results_user_created_idx
  ON public.scan_results (user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS scan_results_message_id_idx
  ON public.scan_results (message_id);

CREATE INDEX IF NOT EXISTS scan_results_user_decision_idx
  ON public.scan_results (user_id, decision, created_at DESC);

-- =============================================================================
-- 6. spam_reports (user-submitted reports bound to their own message)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.spam_reports (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
  message_id uuid NOT NULL,
  report_category text NOT NULL,
  user_feedback text,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT spam_reports_message_owner_fk
    FOREIGN KEY (message_id, user_id)
    REFERENCES public.messages (id, user_id)
    ON DELETE CASCADE,
  CONSTRAINT spam_reports_category_chk CHECK (
    report_category IN (
      'advance_fee',
      'fake_approval',
      'otp_harvesting',
      'identity_theft',
      'phishing_link',
      'impersonation',
      'suspicious_ad',
      'other_scam',
      'false_positive'
    )
  ),
  CONSTRAINT spam_reports_feedback_len_chk CHECK (
    user_feedback IS NULL OR char_length(user_feedback) <= 1000
  )
);

CREATE INDEX IF NOT EXISTS spam_reports_user_created_idx
  ON public.spam_reports (user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS spam_reports_message_id_idx
  ON public.spam_reports (message_id);

-- =============================================================================
-- 7. blocked_senders (unique active sender hash per user)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.blocked_senders (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
  sender_hash text NOT NULL,
  reason text,
  is_active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT blocked_senders_sender_sha256_chk CHECK (sender_hash ~ '^[a-f0-9]{64}$'),
  CONSTRAINT blocked_senders_reason_len_chk CHECK (
    reason IS NULL OR char_length(reason) <= 300
  )
);

CREATE UNIQUE INDEX IF NOT EXISTS blocked_senders_user_active_sender_uidx
  ON public.blocked_senders (user_id, sender_hash)
  WHERE is_active = true;

CREATE INDEX IF NOT EXISTS blocked_senders_user_id_idx
  ON public.blocked_senders (user_id);

-- =============================================================================
-- 8. user_feedback (bound to scan_result owned by the same user)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.user_feedback (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
  scan_result_id uuid NOT NULL,
  feedback_type text NOT NULL,
  feedback_text text,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT user_feedback_scan_result_owner_fk
    FOREIGN KEY (scan_result_id, user_id)
    REFERENCES public.scan_results (id, user_id)
    ON DELETE CASCADE,
  CONSTRAINT user_feedback_type_chk CHECK (
    feedback_type IN ('agree', 'disagree', 'false_positive', 'false_negative', 'helpful', 'not_helpful')
  ),
  CONSTRAINT user_feedback_text_len_chk CHECK (
    feedback_text IS NULL OR char_length(feedback_text) <= 1000
  )
);

CREATE INDEX IF NOT EXISTS user_feedback_user_created_idx
  ON public.user_feedback (user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS user_feedback_scan_result_id_idx
  ON public.user_feedback (scan_result_id);

-- =============================================================================
-- 9. audit_logs (immutable; user_id becomes NULL when user deletes account)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.audit_logs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid REFERENCES public.users (id) ON DELETE SET NULL,
  action text NOT NULL,
  resource_type text NOT NULL,
  resource_id text,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT audit_logs_action_len_chk CHECK (char_length(btrim(action)) BETWEEN 1 AND 120),
  CONSTRAINT audit_logs_resource_type_len_chk CHECK (char_length(btrim(resource_type)) BETWEEN 1 AND 80),
  CONSTRAINT audit_logs_resource_id_len_chk CHECK (
    resource_id IS NULL OR char_length(resource_id) <= 128
  )
);

CREATE INDEX IF NOT EXISTS audit_logs_user_created_idx
  ON public.audit_logs (user_id, created_at DESC)
  WHERE user_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS audit_logs_action_created_idx
  ON public.audit_logs (action, created_at DESC);

DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON public.audit_logs;
CREATE TRIGGER trg_audit_logs_immutable
  BEFORE UPDATE OR DELETE ON public.audit_logs
  FOR EACH ROW
  EXECUTE FUNCTION app_private.prevent_audit_log_mutation();

-- =============================================================================
-- Security-invoker convenience view: latest consent state per user/device/type
-- Respects RLS on public.consent_records because security_invoker = true.
-- =============================================================================
CREATE OR REPLACE VIEW public.active_consent_status
WITH (security_invoker = true)
AS
SELECT DISTINCT ON (user_id, device_id, consent_type)
  id,
  user_id,
  device_id,
  consent_type,
  consent_version,
  granted,
  granted_at,
  revoked_at,
  created_at
FROM public.consent_records
ORDER BY user_id, device_id, consent_type, created_at DESC, id DESC;

-- =============================================================================
-- Auth triggers: auto-create profile & keep phone synced (NO silent consent!)
-- Functions live in app_private (unexposed schema) with empty search_path.
-- =============================================================================
CREATE OR REPLACE FUNCTION app_private.handle_new_auth_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_phone text;
BEGIN
  v_phone := NULL;
  IF NEW.phone IS NOT NULL AND btrim(NEW.phone) <> '' THEN
    IF left(btrim(NEW.phone), 1) = '+' THEN
      v_phone := btrim(NEW.phone);
    ELSE
      v_phone := '+' || btrim(NEW.phone);
    END IF;
    IF v_phone !~ '^\+[1-9][0-9]{6,14}$' THEN
      v_phone := NULL;
    END IF;
  END IF;

  -- Do NOT trust raw_user_meta_data for authorization or account_status.
  -- Do NOT auto-grant sms_processing consent here.
  INSERT INTO public.users (id, phone_number, display_name, account_status)
  VALUES (NEW.id, v_phone, NULL, 'active')
  ON CONFLICT (id) DO NOTHING;

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION app_private.handle_new_auth_user() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
  AFTER INSERT ON auth.users
  FOR EACH ROW
  EXECUTE FUNCTION app_private.handle_new_auth_user();

CREATE OR REPLACE FUNCTION app_private.sync_auth_user_phone()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_phone text;
BEGIN
  v_phone := NULL;
  IF NEW.phone IS NOT NULL AND btrim(NEW.phone) <> '' THEN
    IF left(btrim(NEW.phone), 1) = '+' THEN
      v_phone := btrim(NEW.phone);
    ELSE
      v_phone := '+' || btrim(NEW.phone);
    END IF;
    IF v_phone !~ '^\+[1-9][0-9]{6,14}$' THEN
      v_phone := NULL;
    END IF;
  END IF;

  UPDATE public.users
  SET phone_number = v_phone
  WHERE id = NEW.id;

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION app_private.sync_auth_user_phone() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS on_auth_user_phone_updated ON auth.users;
CREATE TRIGGER on_auth_user_phone_updated
  AFTER UPDATE OF phone ON auth.users
  FOR EACH ROW
  WHEN (OLD.phone IS DISTINCT FROM NEW.phone)
  EXECUTE FUNCTION app_private.sync_auth_user_phone();
