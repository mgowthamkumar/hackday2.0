/**
 * LoanShield AI — BGE Embeddings & pgvector Semantic Search Integration
 *
 * Connects to Member 2's Supporting / AI FastAPI backend (`backend.main:app`):
 *   - BGE Embeddings (`BAAI/bge-small-en-v1.5`, 384 dimensions):
 *       GET    /api/v1/embeddings/health
 *       POST   /api/v1/embeddings
 *       POST   /api/v1/embeddings/batch
 *   - PostgreSQL pgvector Semantic Search (via FastAPI ONLY, never direct DB):
 *       GET    /api/v1/semantic-search/health
 *       POST   /api/v1/semantic-search/index
 *       POST   /api/v1/semantic-search/index/batch
 *       POST   /api/v1/semantic-search/search
 *       DELETE /api/v1/semantic-search/{message_id}
 *
 * Strict rules:
 *   - Model contract is `BAAI/bge-small-en-v1.5` (384-dim) ONLY — never MiniLM.
 *   - Embeddings are NEVER computed inside the browser.
 *   - Browser NEVER connects directly to PostgreSQL.
 */

import { ApiClientError, apiRequest } from './apiClient';
import type {
  BatchEmbeddingResponse,
  EmbeddingHealthResponse,
  EmbeddingResponse,
  SemanticBatchIndexResponse,
  SemanticDeleteResponse,
  SemanticIndexRequest,
  SemanticIndexResponse,
  SemanticSearchHealthResponse,
  SemanticSearchRequest,
  SemanticSearchResponse,
} from './types';

export const BGE_MODEL_ID = 'BAAI/bge-small-en-v1.5';
export const BGE_EMBEDDING_DIMENSION = 384;

const MAX_BATCH_SIZE = 64;

export interface SemanticRequestOptions {
  authToken?: string | null;
  baseUrlOverride?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
}

function assertEmbeddingDimension(embedding?: number[]): void {
  if (embedding !== undefined && embedding.length !== BGE_EMBEDDING_DIMENSION) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: `Embedding must have exactly ${BGE_EMBEDDING_DIMENSION} dimensions (${BGE_MODEL_ID}).`,
    });
  }
}

// ---------------------------------------------------------------------------
// BGE Embedding Endpoints
// ---------------------------------------------------------------------------

export async function checkEmbeddingsHealth(
  options: SemanticRequestOptions = {}
): Promise<EmbeddingHealthResponse> {
  return apiRequest<EmbeddingHealthResponse>({
    target: 'ai',
    path: '/api/v1/embeddings/health',
    method: 'GET',
    ...options,
  });
}

export async function generateEmbedding(
  params: { text: string; isQuery?: boolean },
  options: SemanticRequestOptions = {}
): Promise<EmbeddingResponse> {
  if (!params.text.trim()) {
    throw new ApiClientError({ code: 'invalid_input', message: 'text is required.' });
  }
  return apiRequest<EmbeddingResponse>({
    target: 'ai',
    path: '/api/v1/embeddings',
    method: 'POST',
    body: {
      text: params.text,
      is_query: params.isQuery ?? false,
    },
    ...options,
  });
}

export async function generateEmbeddingBatch(
  params: { texts: string[]; isQuery?: boolean },
  options: SemanticRequestOptions = {}
): Promise<BatchEmbeddingResponse> {
  if (
    !Array.isArray(params.texts) ||
    params.texts.length === 0 ||
    params.texts.length > MAX_BATCH_SIZE
  ) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: `texts must contain between 1 and ${MAX_BATCH_SIZE} items.`,
    });
  }
  return apiRequest<BatchEmbeddingResponse>({
    target: 'ai',
    path: '/api/v1/embeddings/batch',
    method: 'POST',
    body: {
      texts: params.texts,
      is_query: params.isQuery ?? false,
    },
    ...options,
  });
}

// ---------------------------------------------------------------------------
// PostgreSQL pgvector Semantic Search Endpoints
// ---------------------------------------------------------------------------

export async function checkSemanticSearchHealth(
  options: SemanticRequestOptions = {}
): Promise<SemanticSearchHealthResponse> {
  return apiRequest<SemanticSearchHealthResponse>({
    target: 'ai',
    path: '/api/v1/semantic-search/health',
    method: 'GET',
    ...options,
  });
}

export async function indexSemanticMessage(
  payload: SemanticIndexRequest,
  options: SemanticRequestOptions = {}
): Promise<SemanticIndexResponse> {
  if (!payload.message_id.trim()) {
    throw new ApiClientError({ code: 'invalid_input', message: 'message_id is required.' });
  }
  if (!payload.text && !payload.embedding) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'Either text or a 384-dim embedding is required.',
    });
  }
  assertEmbeddingDimension(payload.embedding);

  return apiRequest<SemanticIndexResponse>({
    target: 'ai',
    path: '/api/v1/semantic-search/index',
    method: 'POST',
    body: payload,
    ...options,
  });
}

export async function indexSemanticMessageBatch(
  items: SemanticIndexRequest[],
  options: SemanticRequestOptions = {}
): Promise<SemanticBatchIndexResponse> {
  if (!Array.isArray(items) || items.length === 0 || items.length > MAX_BATCH_SIZE) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: `items must contain between 1 and ${MAX_BATCH_SIZE} entries.`,
    });
  }
  for (const item of items) {
    assertEmbeddingDimension(item.embedding);
  }
  return apiRequest<SemanticBatchIndexResponse>({
    target: 'ai',
    path: '/api/v1/semantic-search/index/batch',
    method: 'POST',
    body: { items },
    ...options,
  });
}

export async function searchSimilarMessages(
  payload: SemanticSearchRequest,
  options: SemanticRequestOptions = {}
): Promise<SemanticSearchResponse> {
  if (!payload.query_text && !payload.query_embedding && !payload.source_message_id) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'Provide query_text, query_embedding, or source_message_id.',
    });
  }
  assertEmbeddingDimension(payload.query_embedding);
  if (payload.limit !== undefined && (payload.limit < 1 || payload.limit > 50)) {
    throw new ApiClientError({
      code: 'invalid_input',
      message: 'Semantic search limit must be between 1 and 50.',
    });
  }

  return apiRequest<SemanticSearchResponse>({
    target: 'ai',
    path: '/api/v1/semantic-search/search',
    method: 'POST',
    body: payload,
    ...options,
  });
}

export async function deleteSemanticIndexEntry(
  messageId: string,
  options: SemanticRequestOptions = {}
): Promise<SemanticDeleteResponse> {
  if (!messageId.trim()) {
    throw new ApiClientError({ code: 'invalid_input', message: 'messageId is required.' });
  }
  return apiRequest<SemanticDeleteResponse>({
    target: 'ai',
    path: `/api/v1/semantic-search/${encodeURIComponent(messageId.trim())}`,
    method: 'DELETE',
    ...options,
  });
}
