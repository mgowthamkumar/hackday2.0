-- LoanShield AI — Migration 01: Extensions & Private Helper Functions
-- Branch: backend-core | Member 1 | Implementation 01
-- Target: PostgreSQL 15+ / Supabase (local config uses PostgreSQL 17)

-- Ensure extensions schema exists (pre-created on Supabase projects).
CREATE SCHEMA IF NOT EXISTS extensions;

-- Enable pgcrypto for gen_random_uuid() if not already enabled.
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA extensions;

-- Dedicated unexposed schema for internal triggers and SECURITY DEFINER helpers.
-- This schema MUST NOT be added to api.schemas in supabase/config.jsonc.
CREATE SCHEMA IF NOT EXISTS app_private;

REVOKE ALL ON SCHEMA app_private FROM PUBLIC, anon, authenticated;
GRANT USAGE ON SCHEMA app_private TO postgres, service_role;

-- Generic updated_at maintenance trigger (SECURITY INVOKER, empty search_path).
CREATE OR REPLACE FUNCTION app_private.set_updated_at()
RETURNS trigger
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = ''
AS $$
BEGIN
  NEW.updated_at = pg_catalog.now();
  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION app_private.set_updated_at() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION app_private.set_updated_at() TO postgres, service_role;

-- Enforce append-only immutability on public.audit_logs while still permitting
-- PostgreSQL's ON DELETE SET NULL cascade on user_id during account deletion.
CREATE OR REPLACE FUNCTION app_private.prevent_audit_log_mutation()
RETURNS trigger
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = ''
AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF current_role NOT IN ('anon', 'authenticated')
       AND OLD.user_id IS NOT NULL
       AND NEW.user_id IS NULL
       AND NEW.id = OLD.id
       AND NEW.action = OLD.action
       AND NEW.resource_type = OLD.resource_type
       AND NEW.resource_id IS NOT DISTINCT FROM OLD.resource_id
       AND NEW.created_at = OLD.created_at
    THEN
      RETURN NEW;
    END IF;
    RAISE EXCEPTION 'audit_logs records are immutable and cannot be updated'
      USING ERRCODE = '42501';
  END IF;

  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'audit_logs records are immutable and cannot be deleted'
      USING ERRCODE = '42501';
  END IF;

  RETURN NULL;
END;
$$;

REVOKE ALL ON FUNCTION app_private.prevent_audit_log_mutation() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION app_private.prevent_audit_log_mutation() TO postgres, service_role;

-- Enforce append-only history on public.consent_records (grants and revocations
-- are recorded as new rows so the consent audit trail is tamper-evident).
CREATE OR REPLACE FUNCTION app_private.prevent_consent_mutation()
RETURNS trigger
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = ''
AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    RAISE EXCEPTION 'consent_records are append-only; insert a new revocation or grant row instead'
      USING ERRCODE = '42501';
  END IF;

  IF TG_OP = 'DELETE' THEN
    -- Allow cascade deletion only when the owning account is being removed
    -- by a privileged backend/database role.
    IF current_role NOT IN ('anon', 'authenticated') THEN
      RETURN OLD;
    END IF;
    RAISE EXCEPTION 'consent_records cannot be deleted directly by users'
      USING ERRCODE = '42501';
  END IF;

  RETURN NULL;
END;
$$;

REVOKE ALL ON FUNCTION app_private.prevent_consent_mutation() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION app_private.prevent_consent_mutation() TO postgres, service_role;
