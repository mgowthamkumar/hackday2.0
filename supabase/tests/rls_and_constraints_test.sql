-- LoanShield AI — Non-Destructive RLS & Constraint Verification Script
-- Run against a LOCAL or STAGING test database only (NEVER production).
-- Everything runs inside a transaction that ALWAYS ends with ROLLBACK.
--
-- Usage:
--   psql "$TEST_DATABASE_URL" -v ON_ERROR_STOP=1 -f supabase/tests/rls_and_constraints_test.sql

BEGIN;

DO $$
DECLARE
  v_user_a uuid := '00000000-0000-0000-0000-0000000000a1';
  v_user_b uuid := '00000000-0000-0000-0000-0000000000b2';
  v_device_a uuid;
  v_msg_a uuid;
  v_scan_a uuid;
  v_count integer;
  v_hash_1 text := repeat('a', 64);
  v_hash_2 text := repeat('b', 64);
  v_caught boolean;
BEGIN
  -- 1. Insert two synthetic auth users (triggers public.users profile creation).
  INSERT INTO auth.users (id, phone, aud, role)
  VALUES
    (v_user_a, '+919000000001', 'authenticated', 'authenticated'),
    (v_user_b, '+919000000002', 'authenticated', 'authenticated');

  SELECT count(*) INTO v_count FROM public.users WHERE id IN (v_user_a, v_user_b);
  IF v_count <> 2 THEN
    RAISE EXCEPTION 'Expected 2 auto-created profiles, got %', v_count;
  END IF;

  -- Confirm auth creation did NOT silently grant SMS consent.
  SELECT count(*) INTO v_count
  FROM public.consent_records
  WHERE user_id = v_user_a AND consent_type = 'sms_processing' AND granted = true;
  IF v_count <> 0 THEN
    RAISE EXCEPTION 'Phone registration must NOT silently grant sms_processing consent';
  END IF;

  -- 2. Verify anonymous role cannot access protected tables.
  PERFORM set_config('role', 'anon', true);
  v_caught := false;
  BEGIN
    PERFORM 1 FROM public.users LIMIT 1;
  EXCEPTION WHEN insufficient_privilege THEN
    v_caught := true;
  END;
  IF NOT v_caught THEN
    RAISE EXCEPTION 'anon role must NOT have SELECT access to public.users';
  END IF;

  -- 3. Act as User A and create device, consent, message, scan result, blocked sender.
  PERFORM set_config('role', 'authenticated', true);
  PERFORM set_config('request.jwt.claims', json_build_object('sub', v_user_a::text, 'role', 'authenticated')::text, true);

  INSERT INTO public.devices (user_id, device_name, platform, device_identifier_hash, app_version)
  VALUES (v_user_a, 'Pixel Test', 'android', v_hash_1, '1.0.0')
  RETURNING id INTO v_device_a;

  INSERT INTO public.consent_records (user_id, device_id, consent_type, consent_version, granted, granted_at)
  VALUES (v_user_a, v_device_a, 'sms_processing', 'v1.0', true, now());

  INSERT INTO public.messages (user_id, device_id, sender_hash, message_preview)
  VALUES (v_user_a, v_device_a, v_hash_2, 'Test non-OTP preview')
  RETURNING id INTO v_msg_a;

  INSERT INTO public.scan_results (message_id, user_id, classification, confidence, risk_score, decision, detection_reasons, model_version)
  VALUES (v_msg_a, v_user_a, 'scam', 0.9400, 92, 'quarantine', '["advance_fee"]'::jsonb, 'test-v1')
  RETURNING id INTO v_scan_a;

  INSERT INTO public.blocked_senders (user_id, sender_hash, reason, is_active)
  VALUES (v_user_a, v_hash_2, 'Repeated scam SMS', true);

  -- Duplicate active blocked sender must fail.
  v_caught := false;
  BEGIN
    INSERT INTO public.blocked_senders (user_id, sender_hash, reason, is_active)
    VALUES (v_user_a, v_hash_2, 'Duplicate attempt', true);
  EXCEPTION WHEN unique_violation THEN
    v_caught := true;
  END;
  IF NOT v_caught THEN
    RAISE EXCEPTION 'Duplicate active blocked_senders row must be rejected';
  END IF;

  -- Consent record mutation must fail (append-only).
  v_caught := false;
  BEGIN
    UPDATE public.consent_records SET granted = false WHERE user_id = v_user_a;
  EXCEPTION WHEN insufficient_privilege THEN
    v_caught := true;
  END;
  IF NOT v_caught THEN
    RAISE EXCEPTION 'authenticated role must NOT UPDATE consent_records';
  END IF;

  -- Audit log insert/update/delete by authenticated user must fail.
  v_caught := false;
  BEGIN
    INSERT INTO public.audit_logs (user_id, action, resource_type)
    VALUES (v_user_a, 'forged', 'user');
  EXCEPTION WHEN insufficient_privilege THEN
    v_caught := true;
  END;
  IF NOT v_caught THEN
    RAISE EXCEPTION 'authenticated role must NOT INSERT into audit_logs';
  END IF;

  -- 4. Switch to User B and verify COMPLETE isolation from User A's records.
  PERFORM set_config('request.jwt.claims', json_build_object('sub', v_user_b::text, 'role', 'authenticated')::text, true);

  SELECT count(*) INTO v_count FROM public.devices;
  IF v_count <> 0 THEN RAISE EXCEPTION 'User B saw User A devices (%)', v_count; END IF;

  SELECT count(*) INTO v_count FROM public.consent_records;
  IF v_count <> 0 THEN RAISE EXCEPTION 'User B saw User A consent_records (%)', v_count; END IF;

  SELECT count(*) INTO v_count FROM public.messages;
  IF v_count <> 0 THEN RAISE EXCEPTION 'User B saw User A messages (%)', v_count; END IF;

  SELECT count(*) INTO v_count FROM public.scan_results;
  IF v_count <> 0 THEN RAISE EXCEPTION 'User B saw User A scan_results (%)', v_count; END IF;

  SELECT count(*) INTO v_count FROM public.blocked_senders;
  IF v_count <> 0 THEN RAISE EXCEPTION 'User B saw User A blocked_senders (%)', v_count; END IF;

  -- Impersonating User A on INSERT must fail RLS.
  v_caught := false;
  BEGIN
    INSERT INTO public.messages (user_id, sender_hash) VALUES (v_user_a, v_hash_2);
  EXCEPTION WHEN insufficient_privilege THEN
    v_caught := true;
  END;
  IF NOT v_caught THEN
    RAISE EXCEPTION 'User B must NOT insert messages with User A user_id';
  END IF;

  -- Cross-user ownership FK test: User B trying to attach scan_result to User A's message must fail.
  v_caught := false;
  BEGIN
    INSERT INTO public.scan_results (message_id, user_id, classification, confidence, risk_score, decision, model_version)
    VALUES (v_msg_a, v_user_b, 'spam', 0.8000, 80, 'review', 'test-v1');
  EXCEPTION WHEN foreign_key_violation THEN
    v_caught := true;
  END;
  IF NOT v_caught THEN
    RAISE EXCEPTION 'Cross-user scan_result -> message FK must be rejected';
  END IF;

  -- Cross-user device modification must affect 0 rows.
  UPDATE public.devices SET device_name = 'Hijacked' WHERE id = v_device_a;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  IF v_count <> 0 THEN
    RAISE EXCEPTION 'User B modified User A device (%)', v_count;
  END IF;

  -- Restore role for clean rollback check.
  RESET role;
  RAISE NOTICE 'ALL RLS, ISOLATION, AND CONSTRAINT CHECKS PASSED (rolling back test data).';
END;
$$;

ROLLBACK;
