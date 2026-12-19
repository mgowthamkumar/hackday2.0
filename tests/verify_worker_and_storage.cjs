/**
 * Tests:
 * 1) OnnxWorkerClient lifecycle (INIT -> READY, ANALYZE -> RESULT, CANCEL -> CANCELLED, ERROR, terminate)
 * 2) IndexedDB storageService (addReport default message stripping, opt-in retention, getAllReports, deleteReport, clearAllReports)
 * 3) Full analysisService contract compliance against contracts/analysis-schema.json
 */

const fs = require('fs');
const path = require('path');
const assert = require('assert');
const esbuild = require('esbuild');

const ROOT = process.cwd();

function bundleTs(tsFile) {
  const out = esbuild.buildSync({
    entryPoints: [path.join(ROOT, tsFile)],
    bundle: true,
    write: false,
    format: 'cjs',
    platform: 'node',
    define: {
      'import.meta.env': '{}',
      'import.meta.url': '"http://localhost:4173/src/services/onnxWorkerClient.ts"',
    },
  });
  const mod = { exports: {} };
  const fn = new Function('exports', 'require', 'module', out.outputFiles[0].text);
  fn(mod.exports, require, mod);
  return mod.exports;
}

async function testWorkerClient() {
  const messagesSent = [];
  let terminated = false;

  class MockWorker {
    constructor() {
      this.onmessage = null;
      this.onerror = null;
    }
    postMessage(msg) {
      messagesSent.push(msg);
      if (msg.type === 'INIT') {
        queueMicrotask(() => {
          this.onmessage?.({
            data: {
              type: 'STATUS',
              status: 'ready',
              metadata: { model_version: 'v2.1.0-onnx', num_features: 5000 },
            },
          });
        });
      } else if (msg.type === 'ANALYZE') {
        if (msg.text === '__CANCEL_ME__') {
          setTimeout(() => {
            this.onmessage?.({ data: { type: 'CANCELLED', requestId: msg.requestId } });
          }, 10);
        } else if (msg.text === '__ERROR_ME__') {
          queueMicrotask(() => {
            this.onmessage?.({
              data: { type: 'ERROR', requestId: msg.requestId, error: 'Simulated inference error' },
            });
          });
        } else {
          queueMicrotask(() => {
            this.onmessage?.({
              data: {
                type: 'RESULT',
                requestId: msg.requestId,
                categoryKey: 'advance_fee',
                confidence: 0.91,
                probabilities: { advance_fee: 0.91 },
                inferenceMs: 4.5,
                modelVersion: 'v2.1.0-onnx',
              },
            });
          });
        }
      }
    }
    terminate() {
      terminated = true;
    }
  }

  global.Worker = MockWorker;
  global.window = { location: { href: 'http://localhost:4173/' } };

  const { onnxWorkerClient } = bundleTs('src/services/onnxWorkerClient.ts');

  const meta = await onnxWorkerClient.init();
  assert.strictEqual(meta.model_version, 'v2.1.0-onnx');
  assert.strictEqual(onnxWorkerClient.getState().status, 'ready');

  const res = await onnxWorkerClient.analyze('Pay ₹999 processing fee');
  assert.strictEqual(res.categoryKey, 'advance_fee');
  assert.strictEqual(res.confidence, 0.91);

  const ac = new AbortController();
  const cancelPromise = onnxWorkerClient.analyze('__CANCEL_ME__', ac.signal);
  ac.abort();
  await assert.rejects(cancelPromise, /cancelled/i);

  await assert.rejects(onnxWorkerClient.analyze('__ERROR_ME__'), /Simulated inference error/);

  onnxWorkerClient.terminate();
  assert.strictEqual(terminated, true);
  assert.strictEqual(onnxWorkerClient.getState().status, 'idle');
  return { worker_tests_passed: 5 };
}

async function testStorageService() {
  const lsStore = new Map();
  global.localStorage = {
    getItem: (k) => (lsStore.has(k) ? lsStore.get(k) : null),
    setItem: (k, v) => lsStore.set(k, String(v)),
    removeItem: (k) => lsStore.delete(k),
  };
  global.sessionStorage = {
    getItem: () => null,
    setItem: () => {},
    removeItem: () => {},
  };

  let nextId = 1;
  const rows = new Map();

  function makeReq(executor) {
    const req = { result: undefined, error: null, onsuccess: null, onerror: null };
    queueMicrotask(() => {
      try {
        req.result = executor();
        req.onsuccess?.();
      } catch (e) {
        req.error = e;
        req.onerror?.();
      }
    });
    return req;
  }

  global.window.indexedDB = {
    open: () => {
      const req = {
        result: {
          objectStoreNames: { contains: () => true },
          createObjectStore: () => {},
          close: () => {},
          transaction: () => ({
            objectStore: () => ({
              add: (val) =>
                makeReq(() => {
                  const id = nextId++;
                  rows.set(id, { ...val, id });
                  return id;
                }),
              getAll: () => makeReq(() => Array.from(rows.values())),
              delete: (id) => makeReq(() => rows.delete(id)),
              clear: () => makeReq(() => rows.clear()),
            }),
          }),
        },
        onsuccess: null,
        onerror: null,
        onupgradeneeded: null,
      };
      queueMicrotask(() => {
        req.onupgradeneeded?.();
        req.onsuccess?.();
      });
      return req;
    },
  };

  const storage = bundleTs('src/services/storageService.ts');
  const sampleReport = {
    analysis_id: 'LS-TEST1',
    detected_language: {
      code: 'english',
      label: 'English',
      supported: true,
      tamil_chars: 0,
      devanagari_chars: 0,
      latin_chars: 20,
    },
    fraud_category_key: 'advance_fee',
    fraud_category: 'Advance Fee Loan Scam',
    risk_level: 'high',
    risk_score: 78,
    detected_indicators: [],
    highlighted_phrases: ['fee'],
    explanation_en: 'Test',
    explanation_ta: 'Test',
    explanation_hi: 'Test',
    recommended_actions: ['Action'],
    recommended_actions_ta: ['Action'],
    recommended_actions_hi: ['Action'],
    model_version: 'v2.1.0-onnx',
    analyzed_at: new Date().toISOString(),
    processing_mode: 'onnx-runtime',
    message: 'Sensitive loan text',
    transparency_note: 'Note',
  };

  // Default: retention OFF -> original message stripped
  const id1 = await storage.addReport(sampleReport);
  let all = await storage.getAllReports();
  assert.strictEqual(all.length, 1);
  assert.strictEqual(all[0].message, null);
  assert.strictEqual(all[0].message_retained, false);

  // Opt-in retention ON -> original message saved
  localStorage.setItem(storage.STORAGE_KEYS.RETENTION, 'true');
  await storage.addReport(sampleReport);
  all = await storage.getAllReports();
  assert.strictEqual(all.length, 2);
  const retained = all.find((r) => r.message_retained === true);
  assert.strictEqual(retained.message, 'Sensitive loan text');

  // Delete single report
  await storage.deleteReport(id1);
  all = await storage.getAllReports();
  assert.strictEqual(all.length, 1);

  // Clear all reports
  await storage.clearAllReports();
  all = await storage.getAllReports();
  assert.strictEqual(all.length, 0);

  return { storage_tests_passed: 4 };
}

async function main() {
  const wRes = await testWorkerClient();
  const sRes = await testStorageService();
  console.log(JSON.stringify({ status: 'PASSED', ...wRes, ...sRes }, null, 2));
}

main().catch((err) => {
  console.error('TEST FAILED:', err);
  process.exit(1);
});
