/// <reference lib="webworker" />
import * as ort from 'onnxruntime-web/wasm';
import {
  ModelMetadata,
  TokenizerVocabConfig,
  vectorizeText,
} from '../services/onnxPreprocessing';

export type WorkerRequest =
  | { type: 'INIT'; baseUrl: string }
  | { type: 'ANALYZE'; requestId: string; text: string }
  | { type: 'CANCEL'; requestId: string };

export type WorkerResponse =
  | { type: 'STATUS'; status: 'loading' | 'ready' | 'error'; metadata?: ModelMetadata; error?: string }
  | {
      type: 'RESULT';
      requestId: string;
      categoryKey: string;
      confidence: number;
      probabilities: Record<string, number>;
      inferenceMs: number;
      modelVersion: string;
    }
  | { type: 'CANCELLED'; requestId: string }
  | { type: 'ERROR'; requestId?: string; error: string };

let session: ort.InferenceSession | null = null;
let vocabConfig: TokenizerVocabConfig | null = null;
let metadata: ModelMetadata | null = null;
let initPromise: Promise<void> | null = null;
const cancelledIds = new Set<string>();

async function initializeModel(baseUrl: string): Promise<void> {
  if (session && vocabConfig && metadata) {
    self.postMessage({ type: 'STATUS', status: 'ready', metadata } satisfies WorkerResponse);
    return;
  }
  if (initPromise) return initPromise;

  initPromise = (async () => {
    self.postMessage({ type: 'STATUS', status: 'loading' } satisfies WorkerResponse);

    const normalizedBase = baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`;
    ort.env.wasm.numThreads = 1;
    ort.env.wasm.proxy = false;
    ort.env.wasm.wasmPaths = `${normalizedBase}ort/`;

    const [metaRes, vocabRes, modelRes] = await Promise.all([
      fetch(`${normalizedBase}models/model_metadata.json`),
      fetch(`${normalizedBase}models/tokenizer_vocab.json`),
      fetch(`${normalizedBase}models/loanshield_classifier.onnx`),
    ]);

    if (!metaRes.ok || !vocabRes.ok || !modelRes.ok) {
      throw new Error(
        `Failed to load ONNX assets (meta=${metaRes.status}, vocab=${vocabRes.status}, model=${modelRes.status}).`
      );
    }

    metadata = (await metaRes.json()) as ModelMetadata;
    vocabConfig = (await vocabRes.json()) as TokenizerVocabConfig;
    const modelBuffer = await modelRes.arrayBuffer();

    session = await ort.InferenceSession.create(modelBuffer, {
      executionProviders: ['wasm'],
    });

    self.postMessage({
      type: 'STATUS',
      status: 'ready',
      metadata,
    } satisfies WorkerResponse);
  })().catch((err) => {
    initPromise = null;
    const message = err instanceof Error ? err.message : 'Failed to initialize ONNX worker.';
    self.postMessage({ type: 'STATUS', status: 'error', error: message } satisfies WorkerResponse);
    throw err;
  });

  return initPromise;
}

async function runAnalysis(requestId: string, text: string): Promise<void> {
  if (cancelledIds.has(requestId)) {
    cancelledIds.delete(requestId);
    self.postMessage({ type: 'CANCELLED', requestId } satisfies WorkerResponse);
    return;
  }
  if (!session || !vocabConfig || !metadata) {
    throw new Error('ONNX model is not initialized yet.');
  }

  const start = performance.now();
  const features = vectorizeText(text, vocabConfig);
  const inputTensor = new ort.Tensor('float32', features, [1, vocabConfig.num_features]);
  const feeds: Record<string, ort.Tensor> = {
    [metadata.onnx_input_name || 'tfidf_features']: inputTensor,
  };

  const outputs = await session.run(feeds);

  if (cancelledIds.has(requestId)) {
    cancelledIds.delete(requestId);
    self.postMessage({ type: 'CANCELLED', requestId } satisfies WorkerResponse);
    return;
  }

  const labelOutputName = metadata.onnx_outputs?.[0] || 'label';
  const probsOutputName = metadata.onnx_outputs?.[1] || 'probabilities';

  const probsTensor = outputs[probsOutputName] || Object.values(outputs)[1];
  const labelTensor = outputs[labelOutputName] || Object.values(outputs)[0];
  const probsData = Array.from(probsTensor.data as Float32Array);

  let bestIdx = 0;
  let bestProb = -1;
  const probabilities: Record<string, number> = {};
  vocabConfig.classes.forEach((cls, idx) => {
    const p = Number(probsData[idx] ?? 0);
    probabilities[cls] = Math.round(p * 10000) / 10000;
    if (p > bestProb) {
      bestProb = p;
      bestIdx = idx;
    }
  });

  const rawLabel = labelTensor?.data?.[0]
    ? String(labelTensor.data[0])
    : vocabConfig.classes[bestIdx] || 'unclassified';

  const threshold = metadata.confidence_threshold ?? 0.25;
  const categoryKey = bestProb < threshold ? 'unclassified' : rawLabel;
  const inferenceMs = Math.round((performance.now() - start) * 100) / 100;

  self.postMessage({
    type: 'RESULT',
    requestId,
    categoryKey,
    confidence: Math.round(bestProb * 10000) / 10000,
    probabilities,
    inferenceMs,
    modelVersion: metadata.model_version,
  } satisfies WorkerResponse);
}

self.onmessage = async (event: MessageEvent<WorkerRequest>) => {
  const msg = event.data;
  try {
    if (msg.type === 'INIT') {
      await initializeModel(msg.baseUrl);
    } else if (msg.type === 'CANCEL') {
      cancelledIds.add(msg.requestId);
    } else if (msg.type === 'ANALYZE') {
      await runAnalysis(msg.requestId, msg.text);
    }
  } catch (err) {
    const error = err instanceof Error ? err.message : 'ONNX worker inference failed.';
    self.postMessage({
      type: 'ERROR',
      requestId: msg.type === 'ANALYZE' ? msg.requestId : undefined,
      error,
    } satisfies WorkerResponse);
  }
};
