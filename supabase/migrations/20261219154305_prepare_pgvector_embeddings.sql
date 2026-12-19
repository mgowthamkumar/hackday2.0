-- LoanShield AI — Migration 04: pgvector Preparation for BAAI/bge-small-en-v1.5
-- Branch: backend-core | Member 1 | Implementation 01
--
-- COORDINATION NOTICE (Member 1 <-> Member 2):
-- - Agreed embedding model: BAAI/bge-small-en-v1.5 (384 dimensions).
-- - Do NOT use MiniLM embeddings or insert fabricated/placeholder vectors.
-- - Confirm final table name/columns with Member 2 (backend-ai) before
--   running semantic-similarity ingestion jobs in production.
-- - No fake embeddings or similarity search functions are created here.

DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_available_extensions WHERE name = 'vector'
  ) THEN
    CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA extensions;

    CREATE TABLE IF NOT EXISTS public.scam_pattern_embeddings (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      pattern_key text NOT NULL UNIQUE,
      category text NOT NULL,
      model_name text NOT NULL DEFAULT 'BAAI/bge-small-en-v1.5',
      model_version text NOT NULL,
      embedding_dimension integer NOT NULL DEFAULT 384,
      embedding extensions.vector(384) NOT NULL,
      metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
      is_active boolean NOT NULL DEFAULT true,
      created_at timestamptz NOT NULL DEFAULT now(),
      updated_at timestamptz NOT NULL DEFAULT now(),
      CONSTRAINT scam_pattern_embeddings_key_len_chk CHECK (
        char_length(btrim(pattern_key)) BETWEEN 1 AND 120
      ),
      CONSTRAINT scam_pattern_embeddings_category_len_chk CHECK (
        char_length(btrim(category)) BETWEEN 1 AND 64
      ),
      CONSTRAINT scam_pattern_embeddings_model_chk CHECK (
        model_name = 'BAAI/bge-small-en-v1.5'
      ),
      CONSTRAINT scam_pattern_embeddings_model_ver_chk CHECK (
        char_length(btrim(model_version)) BETWEEN 1 AND 64
      ),
      CONSTRAINT scam_pattern_embeddings_dim_chk CHECK (
        embedding_dimension = 384
      ),
      CONSTRAINT scam_pattern_embeddings_metadata_obj_chk CHECK (
        jsonb_typeof(metadata) = 'object'
      )
    );

    -- HNSW cosine index provides high recall on empty-to-growing reference tables
    -- without requiring a pre-trained IVFFlat centroid list.
    CREATE INDEX IF NOT EXISTS scam_pattern_embeddings_hnsw_cosine_idx
      ON public.scam_pattern_embeddings
      USING hnsw (embedding extensions.vector_cosine_ops)
      WITH (m = 16, ef_construction = 64);

    CREATE INDEX IF NOT EXISTS scam_pattern_embeddings_category_active_idx
      ON public.scam_pattern_embeddings (category, is_active);

    DROP TRIGGER IF EXISTS trg_scam_pattern_embeddings_updated_at ON public.scam_pattern_embeddings;
    CREATE TRIGGER trg_scam_pattern_embeddings_updated_at
      BEFORE UPDATE ON public.scam_pattern_embeddings
      FOR EACH ROW
      EXECUTE FUNCTION app_private.set_updated_at();

    -- Least-privilege access + RLS:
    -- Global reference patterns contain NO user PII. Authenticated users may
    -- only read active patterns; writes are restricted to service_role.
    REVOKE ALL ON TABLE public.scam_pattern_embeddings FROM PUBLIC, anon, authenticated;
    GRANT SELECT ON TABLE public.scam_pattern_embeddings TO authenticated;
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.scam_pattern_embeddings TO service_role;

    ALTER TABLE public.scam_pattern_embeddings ENABLE ROW LEVEL SECURITY;

    DROP POLICY IF EXISTS scam_pattern_embeddings_select_active ON public.scam_pattern_embeddings;
    CREATE POLICY scam_pattern_embeddings_select_active ON public.scam_pattern_embeddings
      FOR SELECT
      TO authenticated
      USING (is_active = true);
  ELSE
    RAISE NOTICE 'pgvector extension is not available on this PostgreSQL build; skipping public.scam_pattern_embeddings setup.';
  END IF;
END;
$$;
