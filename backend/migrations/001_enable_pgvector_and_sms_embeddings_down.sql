-- Migration 001 (DOWN): Rollback sms_embeddings and sms_message_refs cleanly.

DROP POLICY IF EXISTS sms_embeddings_user_isolation ON sms_embeddings;
DROP POLICY IF EXISTS sms_message_refs_user_isolation ON sms_message_refs;

DROP INDEX IF EXISTS idx_sms_embeddings_hnsw_cosine;
DROP INDEX IF EXISTS idx_sms_embeddings_ivfflat_cosine;
DROP INDEX IF EXISTS idx_sms_embeddings_user_category;
DROP INDEX IF EXISTS idx_sms_embeddings_user_created;

DROP TABLE IF EXISTS sms_embeddings CASCADE;
DROP TABLE IF EXISTS sms_message_refs CASCADE;
