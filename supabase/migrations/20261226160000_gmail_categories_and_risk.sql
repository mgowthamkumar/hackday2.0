-- LoanShield AI — Additive Migration: 16-Category Gmail Classification & Risk Analysis
-- Depends on:
--   20261226000000_gmail_integration.sql
--
-- Safety & Privacy Guarantees:
-- - Additive only: preserves ALL existing rows in public.gmail_connections & public.gmail_messages.
-- - Preserves ALL existing RLS policies and least-privilege grants (no PUBLIC/anon access).
-- - Safe to re-run (uses IF NOT EXISTS / DROP CONSTRAINT IF EXISTS + ADD).

ALTER TABLE public.gmail_messages
  ADD COLUMN IF NOT EXISTS primary_category text,
  ADD COLUMN IF NOT EXISTS subcategory text,
  ADD COLUMN IF NOT EXISTS security_classification text,
  ADD COLUMN IF NOT EXISTS ai_confidence double precision,
  ADD COLUMN IF NOT EXISTS dataset_match_info jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS extracted_urls jsonb NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS auth_results jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS is_unread boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS needs_review boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS dataset_version text;

-- Backfill security_classification honestly from legacy classification where null
UPDATE public.gmail_messages
SET security_classification = CASE
  WHEN classification = 'SAFE' THEN 'SAFE'
  WHEN classification = 'SUSPICIOUS' THEN 'SUSPICIOUS'
  WHEN classification = 'HIGH_RISK' THEN 'HIGH_RISK'
  WHEN classification = 'SPAM' THEN 'MODERATE_RISK'
  ELSE 'PENDING_ANALYSIS'
END
WHERE security_classification IS NULL;

-- Constraints (idempotent replace)
ALTER TABLE public.gmail_messages
  DROP CONSTRAINT IF EXISTS gmail_messages_primary_category_chk;
ALTER TABLE public.gmail_messages
  ADD CONSTRAINT gmail_messages_primary_category_chk CHECK (
    primary_category IS NULL OR primary_category IN (
      'website_login_security',
      'google_security',
      'otp_verification',
      'banking_finance',
      'shopping_ecommerce',
      'social_media',
      'work_professional',
      'education_academic',
      'travel_booking',
      'subscription_billing',
      'government_official',
      'personal_general',
      'promotions_marketing',
      'spam_unwanted',
      'suspicious_fraud',
      'documents_attachments'
    )
  );

ALTER TABLE public.gmail_messages
  DROP CONSTRAINT IF EXISTS gmail_messages_security_class_chk;
ALTER TABLE public.gmail_messages
  ADD CONSTRAINT gmail_messages_security_class_chk CHECK (
    security_classification IS NULL OR security_classification IN (
      'SAFE',
      'LOW_RISK',
      'MODERATE_RISK',
      'SUSPICIOUS',
      'HIGH_RISK',
      'CRITICAL_RISK',
      'NEEDS_REVIEW',
      'PENDING_ANALYSIS'
    )
  );

ALTER TABLE public.gmail_messages
  DROP CONSTRAINT IF EXISTS gmail_messages_confidence_chk;
ALTER TABLE public.gmail_messages
  ADD CONSTRAINT gmail_messages_confidence_chk CHECK (
    ai_confidence IS NULL OR (ai_confidence >= 0 AND ai_confidence <= 1)
  );

ALTER TABLE public.gmail_messages
  DROP CONSTRAINT IF EXISTS gmail_messages_dataset_match_obj_chk;
ALTER TABLE public.gmail_messages
  ADD CONSTRAINT gmail_messages_dataset_match_obj_chk CHECK (
    jsonb_typeof(dataset_match_info) = 'object'
  );

ALTER TABLE public.gmail_messages
  DROP CONSTRAINT IF EXISTS gmail_messages_extracted_urls_arr_chk;
ALTER TABLE public.gmail_messages
  ADD CONSTRAINT gmail_messages_extracted_urls_arr_chk CHECK (
    jsonb_typeof(extracted_urls) = 'array'
  );

ALTER TABLE public.gmail_messages
  DROP CONSTRAINT IF EXISTS gmail_messages_auth_results_obj_chk;
ALTER TABLE public.gmail_messages
  ADD CONSTRAINT gmail_messages_auth_results_obj_chk CHECK (
    jsonb_typeof(auth_results) = 'object'
  );

-- Targeted per-user indexes for 16-category filtering, security pills & review queue
CREATE INDEX IF NOT EXISTS gmail_messages_user_primary_cat_idx
  ON public.gmail_messages (user_id, primary_category)
  WHERE primary_category IS NOT NULL;

CREATE INDEX IF NOT EXISTS gmail_messages_user_security_class_idx
  ON public.gmail_messages (user_id, security_classification)
  WHERE security_classification IS NOT NULL;

CREATE INDEX IF NOT EXISTS gmail_messages_user_needs_review_idx
  ON public.gmail_messages (user_id, needs_review)
  WHERE needs_review = true;

-- Ensure RLS stays enabled (no policy changes required; existing policies cover new columns)
ALTER TABLE public.gmail_messages ENABLE ROW LEVEL SECURITY;
