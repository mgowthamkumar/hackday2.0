-- Migration 001 (UP): Enable pgvector and create privacy-preserving SMS embedding tables.
-- Stores ONLY message references, metadata, and 384-d normalized BGE vectors (never raw SMS bodies).

CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS sms_message_refs (
    id BIGSERIAL PRIMARY KEY,
    message_id TEXT NOT NULL,
    user_id TEXT NOT NULL DEFAULT 'anonymous',
    source_type TEXT NOT NULL DEFAULT 'sms',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_sms_message_refs_user_message UNIQUE (user_id, message_id)
);

CREATE TABLE IF NOT EXISTS sms_embeddings (
    id BIGSERIAL PRIMARY KEY,
    message_id TEXT NOT NULL,
    user_id TEXT NOT NULL DEFAULT 'anonymous',
    message_ref_id BIGINT NOT NULL REFERENCES sms_message_refs(id) ON DELETE CASCADE,
    embedding vector(384) NOT NULL,
    message_category TEXT,
    source_type TEXT NOT NULL DEFAULT 'sms',
    model_name TEXT NOT NULL DEFAULT 'BAAI/bge-small-en-v1.5',
    model_version TEXT NOT NULL DEFAULT 'v1.0.0-bge',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_sms_embeddings_user_message UNIQUE (user_id, message_id)
);

CREATE INDEX IF NOT EXISTS idx_sms_embeddings_user_category
    ON sms_embeddings (user_id, message_category);

CREATE INDEX IF NOT EXISTS idx_sms_embeddings_user_created
    ON sms_embeddings (user_id, created_at DESC);

-- Vector similarity index: prefer HNSW cosine distance; fall back to IVFFlat if HNSW unsupported.
DO $$
BEGIN
    CREATE INDEX IF NOT EXISTS idx_sms_embeddings_hnsw_cosine
        ON sms_embeddings
        USING hnsw (embedding vector_cosine_ops)
        WITH (m = 16, ef_construction = 64);
EXCEPTION
    WHEN OTHERS THEN
        BEGIN
            CREATE INDEX IF NOT EXISTS idx_sms_embeddings_ivfflat_cosine
                ON sms_embeddings
                USING ivfflat (embedding vector_cosine_ops)
                WITH (lists = 100);
        EXCEPTION
            WHEN OTHERS THEN
                RAISE NOTICE 'pgvector similarity index could not be created; falling back to exact scan.';
        END;
END $$;

-- Strict per-user isolation via Row-Level Security (works with both PostgreSQL app.current_user_id and Supabase auth.uid()).
ALTER TABLE sms_message_refs ENABLE ROW LEVEL SECURITY;
ALTER TABLE sms_embeddings ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_policies WHERE tablename = 'sms_message_refs' AND policyname = 'sms_message_refs_user_isolation'
    ) THEN
        CREATE POLICY sms_message_refs_user_isolation ON sms_message_refs
            USING (
                user_id = COALESCE(
                    NULLIF(current_setting('app.current_user_id', true), ''),
                    NULLIF(current_setting('request.jwt.claim.sub', true), '')
                )
            )
            WITH CHECK (
                user_id = COALESCE(
                    NULLIF(current_setting('app.current_user_id', true), ''),
                    NULLIF(current_setting('request.jwt.claim.sub', true), '')
                )
            );
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_policies WHERE tablename = 'sms_embeddings' AND policyname = 'sms_embeddings_user_isolation'
    ) THEN
        CREATE POLICY sms_embeddings_user_isolation ON sms_embeddings
            USING (
                user_id = COALESCE(
                    NULLIF(current_setting('app.current_user_id', true), ''),
                    NULLIF(current_setting('request.jwt.claim.sub', true), '')
                )
            )
            WITH CHECK (
                user_id = COALESCE(
                    NULLIF(current_setting('app.current_user_id', true), ''),
                    NULLIF(current_setting('request.jwt.claim.sub', true), '')
                )
            );
    END IF;
END $$;
