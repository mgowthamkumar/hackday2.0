-- LoanShield AI — Migration 03: Least-Privilege Grants & Row Level Security
-- Branch: backend-core | Member 1 | Implementation 01
--
-- Security checklist compliance:
-- - Explicit REVOKE from PUBLIC/anon/authenticated followed by minimal GRANTs.
-- - RLS enabled on EVERY user-owned table in public schema.
-- - Uses `TO authenticated` (never deprecated `auth.role()`).
-- - Wraps auth.uid() as `(select auth.uid())` for Postgres initPlan caching.
-- - Every UPDATE policy specifies BOTH `USING` and `WITH CHECK`.
-- - Never references `user_metadata` in authorization policies.
-- - `anon` has zero access to protected user tables.

-- =============================================================================
-- 1. Baseline least-privilege grants
-- =============================================================================
REVOKE ALL ON TABLE
  public.users,
  public.devices,
  public.consent_records,
  public.messages,
  public.scan_results,
  public.spam_reports,
  public.blocked_senders,
  public.user_feedback,
  public.audit_logs,
  public.active_consent_status
FROM PUBLIC, anon, authenticated;

-- Authenticated user privileges (row visibility further restricted by RLS below).
GRANT SELECT ON TABLE public.users TO authenticated;
GRANT UPDATE (display_name) ON TABLE public.users TO authenticated;

GRANT SELECT, INSERT, DELETE ON TABLE public.devices TO authenticated;
GRANT UPDATE (device_name, app_version, is_active, last_seen_at) ON TABLE public.devices TO authenticated;

GRANT SELECT, INSERT ON TABLE public.consent_records TO authenticated;
GRANT SELECT ON TABLE public.active_consent_status TO authenticated;

GRANT SELECT, INSERT, DELETE ON TABLE public.messages TO authenticated;

GRANT SELECT, INSERT, DELETE ON TABLE public.scan_results TO authenticated;

GRANT SELECT, INSERT, DELETE ON TABLE public.spam_reports TO authenticated;

GRANT SELECT, INSERT, DELETE ON TABLE public.blocked_senders TO authenticated;
GRANT UPDATE (reason, is_active) ON TABLE public.blocked_senders TO authenticated;

GRANT SELECT, INSERT, DELETE ON TABLE public.user_feedback TO authenticated;

-- Audit logs are strictly read-only for ordinary users (no INSERT/UPDATE/DELETE).
GRANT SELECT ON TABLE public.audit_logs TO authenticated;

-- Server-side service_role retains controlled table access (bypasses RLS in Supabase).
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
  public.users,
  public.devices,
  public.consent_records,
  public.messages,
  public.scan_results,
  public.spam_reports,
  public.blocked_senders,
  public.user_feedback
TO service_role;

GRANT SELECT, INSERT ON TABLE public.audit_logs TO service_role;
GRANT SELECT ON TABLE public.active_consent_status TO service_role;

-- =============================================================================
-- 2. Enable RLS on every user-owned table
-- =============================================================================
ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.consent_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scan_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.spam_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.blocked_senders ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_feedback ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;

-- =============================================================================
-- 3. Policies: public.users
--    Profile creation happens via auth.users trigger (or service_role).
--    Account deletion happens server-side after revoking sessions.
-- =============================================================================
DROP POLICY IF EXISTS users_select_own ON public.users;
CREATE POLICY users_select_own ON public.users
  FOR SELECT
  TO authenticated
  USING ((select auth.uid()) = id);

DROP POLICY IF EXISTS users_update_own ON public.users;
CREATE POLICY users_update_own ON public.users
  FOR UPDATE
  TO authenticated
  USING ((select auth.uid()) = id)
  WITH CHECK ((select auth.uid()) = id);

-- =============================================================================
-- 4. Policies: public.devices
-- =============================================================================
DROP POLICY IF EXISTS devices_select_own ON public.devices;
CREATE POLICY devices_select_own ON public.devices
  FOR SELECT
  TO authenticated
  USING ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS devices_insert_own ON public.devices;
CREATE POLICY devices_insert_own ON public.devices
  FOR INSERT
  TO authenticated
  WITH CHECK ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS devices_update_own ON public.devices;
CREATE POLICY devices_update_own ON public.devices
  FOR UPDATE
  TO authenticated
  USING ((select auth.uid()) = user_id)
  WITH CHECK ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS devices_delete_own ON public.devices;
CREATE POLICY devices_delete_own ON public.devices
  FOR DELETE
  TO authenticated
  USING ((select auth.uid()) = user_id);

-- =============================================================================
-- 5. Policies: public.consent_records (append-only history)
-- =============================================================================
DROP POLICY IF EXISTS consent_records_select_own ON public.consent_records;
CREATE POLICY consent_records_select_own ON public.consent_records
  FOR SELECT
  TO authenticated
  USING ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS consent_records_insert_own ON public.consent_records;
CREATE POLICY consent_records_insert_own ON public.consent_records
  FOR INSERT
  TO authenticated
  WITH CHECK ((select auth.uid()) = user_id);

-- =============================================================================
-- 6. Policies: public.messages
-- =============================================================================
DROP POLICY IF EXISTS messages_select_own ON public.messages;
CREATE POLICY messages_select_own ON public.messages
  FOR SELECT
  TO authenticated
  USING ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS messages_insert_own ON public.messages;
CREATE POLICY messages_insert_own ON public.messages
  FOR INSERT
  TO authenticated
  WITH CHECK ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS messages_delete_own ON public.messages;
CREATE POLICY messages_delete_own ON public.messages
  FOR DELETE
  TO authenticated
  USING ((select auth.uid()) = user_id);

-- =============================================================================
-- 7. Policies: public.scan_results
--    Ownership of message_id is also enforced by composite FK (message_id, user_id).
-- =============================================================================
DROP POLICY IF EXISTS scan_results_select_own ON public.scan_results;
CREATE POLICY scan_results_select_own ON public.scan_results
  FOR SELECT
  TO authenticated
  USING ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS scan_results_insert_own ON public.scan_results;
CREATE POLICY scan_results_insert_own ON public.scan_results
  FOR INSERT
  TO authenticated
  WITH CHECK ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS scan_results_delete_own ON public.scan_results;
CREATE POLICY scan_results_delete_own ON public.scan_results
  FOR DELETE
  TO authenticated
  USING ((select auth.uid()) = user_id);

-- =============================================================================
-- 8. Policies: public.spam_reports
-- =============================================================================
DROP POLICY IF EXISTS spam_reports_select_own ON public.spam_reports;
CREATE POLICY spam_reports_select_own ON public.spam_reports
  FOR SELECT
  TO authenticated
  USING ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS spam_reports_insert_own ON public.spam_reports;
CREATE POLICY spam_reports_insert_own ON public.spam_reports
  FOR INSERT
  TO authenticated
  WITH CHECK ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS spam_reports_delete_own ON public.spam_reports;
CREATE POLICY spam_reports_delete_own ON public.spam_reports
  FOR DELETE
  TO authenticated
  USING ((select auth.uid()) = user_id);

-- =============================================================================
-- 9. Policies: public.blocked_senders
-- =============================================================================
DROP POLICY IF EXISTS blocked_senders_select_own ON public.blocked_senders;
CREATE POLICY blocked_senders_select_own ON public.blocked_senders
  FOR SELECT
  TO authenticated
  USING ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS blocked_senders_insert_own ON public.blocked_senders;
CREATE POLICY blocked_senders_insert_own ON public.blocked_senders
  FOR INSERT
  TO authenticated
  WITH CHECK ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS blocked_senders_update_own ON public.blocked_senders;
CREATE POLICY blocked_senders_update_own ON public.blocked_senders
  FOR UPDATE
  TO authenticated
  USING ((select auth.uid()) = user_id)
  WITH CHECK ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS blocked_senders_delete_own ON public.blocked_senders;
CREATE POLICY blocked_senders_delete_own ON public.blocked_senders
  FOR DELETE
  TO authenticated
  USING ((select auth.uid()) = user_id);

-- =============================================================================
-- 10. Policies: public.user_feedback
-- =============================================================================
DROP POLICY IF EXISTS user_feedback_select_own ON public.user_feedback;
CREATE POLICY user_feedback_select_own ON public.user_feedback
  FOR SELECT
  TO authenticated
  USING ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS user_feedback_insert_own ON public.user_feedback;
CREATE POLICY user_feedback_insert_own ON public.user_feedback
  FOR INSERT
  TO authenticated
  WITH CHECK ((select auth.uid()) = user_id);

DROP POLICY IF EXISTS user_feedback_delete_own ON public.user_feedback;
CREATE POLICY user_feedback_delete_own ON public.user_feedback
  FOR DELETE
  TO authenticated
  USING ((select auth.uid()) = user_id);

-- =============================================================================
-- 11. Policies: public.audit_logs (read own rows only; immutable)
-- =============================================================================
DROP POLICY IF EXISTS audit_logs_select_own ON public.audit_logs;
CREATE POLICY audit_logs_select_own ON public.audit_logs
  FOR SELECT
  TO authenticated
  USING ((select auth.uid()) = user_id);
