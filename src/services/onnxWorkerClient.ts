import { ModelMetadata } from './onnxPreprocessing';
import type { WorkerRequest, WorkerResponse } from '../workers/onnxWorker';

export type OnnxStatus = 'idle' | 'loading' | 'ready' | 'error';

export interface OnnxPredictionResult {
  categoryKey: string;
  confidence: number;
  probabilities: Record<string, number>;
  inferenceMs: number;
  modelVersion: string;
}

type StatusListener = (status: OnnxStatus, metadata?: ModelMetadata | null, error?: string | null) => void;

class OnnxWorkerClient {
  private worker: Worker | null = null;
  private status: OnnxStatus = 'idle';
  private metadata: ModelMetadata | null = null;
  private lastError: string | null = null;
  private initPromise: Promise<ModelMetadata> | null = null;
  private listeners = new Set<StatusListener>();
  private pending = new Map<
    string,
    {
      resolve: (res: OnnxPredictionResult) => void;
      reject: (err: Error) => void;
    }
  >();

  private notify(): void {
    for (const listener of this.listeners) {
      listener(this.status, this.metadata, this.lastError);
    }
  }

  subscribe(listener: StatusListener): () => void {
    this.listeners.add(listener);
    listener(this.status, this.metadata, this.lastError);
    return () => {
      this.listeners.delete(listener);
    };
  }

  getState() {
    return {
      status: this.status,
      metadata: this.metadata,
      error: this.lastError,
    };
  }

  async init(): Promise<ModelMetadata> {
    if (this.status === 'ready' && this.metadata) {
      return this.metadata;
    }
    if (this.initPromise) {
      return this.initPromise;
    }

    if (typeof Worker === 'undefined') {
      this.status = 'error';
      this.lastError = 'Web Workers are not supported in this browser.';
      this.notify();
      throw new Error(this.lastError);
    }

    this.status = 'loading';
    this.lastError = null;
    this.notify();

    this.initPromise = new Promise<ModelMetadata>((resolve, reject) => {
      const worker = new Worker(new URL('../workers/onnxWorker.ts', import.meta.url), {
        type: 'module',
      });
      this.worker = worker;

      worker.onmessage = (event: MessageEvent<WorkerResponse>) => {
        const msg = event.data;
        if (msg.type === 'STATUS') {
          this.status = msg.status;
          if (msg.metadata) this.metadata = msg.metadata;
          if (msg.error) this.lastError = msg.error;
          this.notify();
          if (msg.status === 'ready' && msg.metadata) {
            resolve(msg.metadata);
          } else if (msg.status === 'error') {
            this.initPromise = null;
            reject(new Error(msg.error || 'Failed to load ONNX model.'));
          }
        } else if (msg.type === 'RESULT') {
          const entry = this.pending.get(msg.requestId);
          if (entry) {
            this.pending.delete(msg.requestId);
            entry.resolve({
              categoryKey: msg.categoryKey,
              confidence: msg.confidence,
              probabilities: msg.probabilities,
              inferenceMs: msg.inferenceMs,
              modelVersion: msg.modelVersion,
            });
          }
        } else if (msg.type === 'CANCELLED') {
          const entry = this.pending.get(msg.requestId);
          if (entry) {
            this.pending.delete(msg.requestId);
            entry.reject(new Error('Analysis cancelled.'));
          }
        } else if (msg.type === 'ERROR') {
          if (msg.requestId) {
            const entry = this.pending.get(msg.requestId);
            if (entry) {
              this.pending.delete(msg.requestId);
              entry.reject(new Error(msg.error));
            }
          } else {
            this.status = 'error';
            this.lastError = msg.error;
            this.initPromise = null;
            this.notify();
            reject(new Error(msg.error));
          }
        }
      };

      worker.onerror = (err) => {
        this.status = 'error';
        this.lastError = err.message || 'ONNX Web Worker crashed.';
        this.initPromise = null;
        this.notify();
        reject(new Error(this.lastError));
      };

      const baseUrl =
        typeof window !== 'undefined'
          ? new URL(import.meta.env.BASE_URL || './', window.location.href).href
          : '/';
      worker.postMessage({ type: 'INIT', baseUrl } satisfies WorkerRequest);
    });

    return this.initPromise;
  }

  async analyze(text: string, signal?: AbortSignal): Promise<OnnxPredictionResult> {
    await this.init();
    if (!this.worker) {
      throw new Error('ONNX worker is unavailable.');
    }

    const requestId = `req-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;

    return new Promise<OnnxPredictionResult>((resolve, reject) => {
      if (signal?.aborted) {
        reject(new Error('Analysis cancelled.'));
        return;
      }

      const onAbort = () => {
        this.cancel(requestId);
      };
      signal?.addEventListener('abort', onAbort, { once: true });

      this.pending.set(requestId, {
        resolve: (res) => {
          signal?.removeEventListener('abort', onAbort);
          resolve(res);
        },
        reject: (err) => {
          signal?.removeEventListener('abort', onAbort);
          reject(err);
        },
      });

      this.worker!.postMessage({
        type: 'ANALYZE',
        requestId,
        text,
      } satisfies WorkerRequest);
    });
  }

  cancel(requestId: string): void {
    if (this.worker) {
      this.worker.postMessage({ type: 'CANCEL', requestId } satisfies WorkerRequest);
    }
  }

  terminate(): void {
    if (this.worker) {
      this.worker.terminate();
      this.worker = null;
    }
    for (const entry of this.pending.values()) {
      entry.reject(new Error('Worker terminated.'));
    }
    this.pending.clear();
    this.initPromise = null;
    this.status = 'idle';
    this.notify();
  }
}

export const onnxWorkerClient = new OnnxWorkerClient();
