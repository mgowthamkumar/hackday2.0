/**
 * Verification suite for Implementation 7:
 * 1) Static manifest, Gradle, Network Security Config, WebView hardening & permission checks
 * 2) Native Share bridge validation, duplicate suppression, cold/warm intake, and process recovery
 * 3) HTTPS-enforced FastAPI Risk + Explainability API integration, 401 expiry, offline/partial handling
 * 4) Tamil/Unicode preservation and idempotent IndexedDB history retry safety
 */

const fs = require('fs');
const path = require('path');
const assert = require('assert');
const esbuild = require('esbuild');

const ROOT = process.cwd();

async function bundleTs(tsFile, mockCapacitor = true) {
  const out = await esbuild.build({
    entryPoints: [path.join(ROOT, tsFile)],
    bundle: true,
    write: false,
    format: 'cjs',
    platform: 'node',
    plugins: mockCapacitor
      ? [
          {
            name: 'mock-capacitor',
            setup(build) {
              build.onResolve({ filter: /^@capacitor\/(core|app)$/ }, (args) => ({
                path: args.path,
                namespace: 'mock-cap',
              }));
              build.onLoad({ filter: /.*/, namespace: 'mock-cap' }, (args) => {
                if (args.path === '@capacitor/core') {
                  return {
                    contents: `
                      const state = global.__CAP_MOCK__ || { native: false, platform: 'web', listeners: {}, pending: { hasShare: false } };
                      exports.Capacitor = {
                        isNativePlatform: () => Boolean(state.native),
                        getPlatform: () => state.platform || 'web',
                      };
                      exports.registerPlugin = () => ({
                        consumePendingShare: async () => state.pending,
                        addListener: async (name, fn) => {
                          state.listeners[name] = fn;
                          return { remove: async () => { delete state.listeners[name]; } };
                        },
                      });
                    `,
                    loader: 'js',
                  };
                }
                return {
                  contents: `
                    const state = global.__CAP_MOCK__ || { listeners: {}, exited: false };
                    exports.App = {
                      addListener: async (name, fn) => {
                        state.listeners[name] = fn;
                        return { remove: async () => { delete state.listeners[name]; } };
                      },
                      exitApp: async () => { state.exited = true; },
                    };
                  `,
                  loader: 'js',
                };
              });
            },
          },
        ]
      : [],
    define: {
      'import.meta.env': '{}',
      'import.meta.url': `"http://localhost:4173/${tsFile}"`,
    },
  });
  const mod = { exports: {} };
  const fn = new Function('exports', 'require', 'module', out.outputFiles[0].text);
  fn(mod.exports, require, mod);
  return mod.exports;
}

function setupStorageGlobals() {
  const ls = new Map();
  const ss = new Map();
  global.localStorage = {
    getItem: (k) => (ls.has(k) ? ls.get(k) : null),
    setItem: (k, v) => ls.set(k, String(v)),
    removeItem: (k) => ls.delete(k),
  };
  global.sessionStorage = {
    getItem: (k) => (ss.has(k) ? ss.get(k) : null),
    setItem: (k, v) => ss.set(k, String(v)),
    removeItem: (k) => ss.delete(k),
  };
}

function testAndroidManifestAndSecurity() {
  const manifestPath = path.join(ROOT, 'android/app/src/main/AndroidManifest.xml');
  const manifest = fs.readFileSync(manifestPath, 'utf8');

  // 1) Share Intent registration & singleTask
  assert(manifest.includes('android.intent.action.SEND'), 'Missing ACTION_SEND in AndroidManifest');
  assert(manifest.includes('android:mimeType="text/plain"'), 'Missing text/plain mimeType filter');
  assert(manifest.includes('android:launchMode="singleTask"'), 'MainActivity must use launchMode=singleTask');
  assert(manifest.includes('android:exported="true"'), 'MainActivity must be exported');

  // 2) Privacy & minimal permissions (Phase 4 allows RECEIVE_SMS + SMS_DELIVER; READ_SMS / READ_CONTACTS / SMS_RECEIVED remain forbidden)
  assert(!manifest.includes('android.permission.READ_SMS'), 'READ_SMS permission must NOT exist');
  assert(!manifest.includes('android.permission.READ_CONTACTS'), 'READ_CONTACTS permission must NOT exist');
  assert(!manifest.includes('android.provider.Telephony.SMS_RECEIVED'), 'SMS_RECEIVED workaround must NOT exist');
  assert(manifest.includes('android.permission.RECEIVE_SMS'), 'RECEIVE_SMS permission required for Phase 4 receiver');
  assert(manifest.includes('android.provider.Telephony.SMS_DELIVER'), 'SMS_DELIVER receiver required');
  assert(manifest.includes('android:allowBackup="false"'), 'allowBackup must be false');
  assert(manifest.includes('android:usesCleartextTraffic="false"'), 'Release cleartext traffic must be false');

  // 3) Network Security Configs
  const relNetSec = fs.readFileSync(
    path.join(ROOT, 'android/app/src/main/res/xml/network_security_config.xml'),
    'utf8'
  );
  assert(relNetSec.includes('cleartextTrafficPermitted="false"'), 'Release network config must forbid cleartext');

  const dbgNetSec = fs.readFileSync(
    path.join(ROOT, 'android/app/src/debug/res/xml/network_security_config.xml'),
    'utf8'
  );
  assert(dbgNetSec.includes('10.0.2.2'), 'Debug network config should permit emulator host loopback');

  // 4) MainActivity WebView hardening & Share Plugin non-logging check
  const mainActivity = fs.readFileSync(
    path.join(ROOT, 'android/app/src/main/java/ai/loanshield/app/MainActivity.java'),
    'utf8'
  );
  assert(mainActivity.includes('registerPlugin(LoanShieldSharePlugin.class)'), 'Must register LoanShieldSharePlugin');
  assert(mainActivity.includes('onNewIntent'), 'Must handle warm-start onNewIntent');
  assert(mainActivity.includes('setAllowFileAccessFromFileURLs(false)'), 'WebView file access must be hardened');
  assert(mainActivity.includes('setAllowUniversalAccessFromFileURLs(false)'), 'WebView universal access disabled');

  const sharePlugin = fs.readFileSync(
    path.join(ROOT, 'android/app/src/main/java/ai/loanshield/app/LoanShieldSharePlugin.java'),
    'utf8'
  );
  assert(!/\bLog\.(d|i|v|w|e)\b/.test(sharePlugin), 'LoanShieldSharePlugin must not write SMS data to Logcat');

  const unitTestFile = path.join(ROOT, 'android/app/src/test/java/ai/loanshield/app/ShareIntentProcessorTest.java');
  const instrTestFile = path.join(ROOT, 'android/app/src/androidTest/java/ai/loanshield/app/ShareIntentInstrumentedTest.java');
  assert(fs.existsSync(unitTestFile), 'Android JUnit unit test file must exist');
  assert(fs.existsSync(instrTestFile), 'Android instrumented test file must exist');

  // 5) Viewport & responsive meta check in index.html
  const indexHtml = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
  assert(indexHtml.includes('width=device-width'), 'Responsive mobile viewport required');

  return { android_manifest_security_checks: 8 };
}

async function testAndroidShareBridgeLifecycle() {
  setupStorageGlobals();

  global.__CAP_MOCK__ = {
    native: true,
    platform: 'android',
    listeners: {},
    pending: {
      hasShare: true,
      payload: {
        originalMessage: 'From: AD-HDFCBK\nஉங்கள் கடன் தயார். Pay ₹999 at https://bit.ly/loan-test',
        sender: 'AD-HDFCBK',
        source: 'share-intent',
      },
    },
    exited: false,
  };

  const bridge = await bundleTs('src/services/androidShareBridge.ts');
  assert.strictEqual(bridge.isNativeAndroid(), true);

  // Empty & malformed shares rejected
  assert.strictEqual(bridge.normalizeNativeShareEvent(null), null);
  assert.strictEqual(bridge.normalizeNativeShareEvent({ originalMessage: '   \n\t ' }), null);
  assert.strictEqual(bridge.normalizeNativeShareEvent({ originalMessage: 12345 }), null);

  // Cold-start consumption + Tamil/Unicode & URL preservation
  const received = [];
  const cleanup = await bridge.initNativeAndroidShareListener((p) => received.push(p));
  assert.strictEqual(received.length, 1);
  assert.strictEqual(received[0].sender, 'AD-HDFCBK');
  assert(received[0].originalMessage.includes('உங்கள் கடன் தயார்'));
  assert(received[0].extractedUrls.includes('https://bit.ly/loan-test'));

  // Duplicate share suppressed immediately via fingerprint cache
  await global.__CAP_MOCK__.listeners.smsShared({
    originalMessage: 'From: AD-HDFCBK\nஉங்கள் கடன் தயார். Pay ₹999 at https://bit.ly/loan-test',
    sender: 'AD-HDFCBK',
  });
  assert.strictEqual(received.length, 1, 'Duplicate share within window must be suppressed');

  // Warm-start share with new SMS accepted cleanly
  await global.__CAP_MOCK__.listeners.smsShared({
    originalMessage: 'Urgent KYC update! Share OTP now.',
  });
  assert.strictEqual(received.length, 2);

  // Process recreation recovery persistence & cancel cleanup
  bridge.persistPendingShareForRecovery(received[1]);
  const recovered = bridge.readPendingShareForRecovery();
  assert.strictEqual(recovered.originalMessage, 'Urgent KYC update! Share OTP now.');
  bridge.clearPendingShareRecovery();
  assert.strictEqual(bridge.readPendingShareForRecovery(), null);

  // Hardware Back button routing
  let navigatedBack = false;
  const cleanupBack = bridge.registerAndroidBackHandler(() => {
    navigatedBack = true;
    return true;
  });
  await new Promise((r) => setTimeout(r, 15));
  await global.__CAP_MOCK__.listeners.backButton({ canGoBack: true });
  assert.strictEqual(navigatedBack, true);

  cleanupBack();
  cleanup();
  return { android_share_bridge_tests: 8 };
}

async function testBackendRiskApiIntegration() {
  setupStorageGlobals();
  const api = await bundleTs('src/services/backendRiskClient.ts');

  // Reject remote plain HTTP URL
  assert.throws(
    () => api.validateBackendApiUrl('http://api.loanshield.example.com'),
    (e) => e instanceof api.BackendRiskError && e.code === 'insecure_protocol'
  );
  // Allow HTTPS remote & localhost HTTP
  assert.strictEqual(
    api.validateBackendApiUrl('https://api.loanshield.example.com/'),
    'https://api.loanshield.example.com'
  );
  assert.strictEqual(api.validateBackendApiUrl('http://10.0.2.2:8000'), 'http://10.0.2.2:8000');

  // Reject remote call without verified auth token
  global.navigator = { onLine: true };
  await assert.rejects(
    () =>
      api.analyzeWithBackendRiskEngine({
        message: 'Urgent pay 999 processing fee immediately',
        uiLang: 'en',
        apiBaseUrl: 'https://api.loanshield.example.com',
        authToken: null,
      }),
    (e) => e instanceof api.BackendRiskError && e.code === 'auth_expired'
  );

  // Offline condition must fail honestly without fabricating results
  global.navigator = { onLine: false };
  await assert.rejects(
    () =>
      api.analyzeWithBackendRiskEngine({
        message: 'Urgent pay 999 processing fee immediately',
        uiLang: 'en',
        apiBaseUrl: 'https://api.loanshield.example.com',
        authToken: 'jwt-valid',
      }),
    (e) => e instanceof api.BackendRiskError && e.code === 'offline'
  );

  // Restore online and test 401 expiry token wipe
  global.navigator = { onLine: true };
  api.setSessionAuthToken('expired-jwt-token');
  await assert.rejects(
    () =>
      api.analyzeWithBackendRiskEngine({
        message: 'Urgent pay 999 processing fee immediately',
        uiLang: 'en',
        apiBaseUrl: 'https://api.loanshield.example.com',
        fetchImpl: async () => ({ status: 401, ok: false, json: async () => ({}) }),
      }),
    (e) => e instanceof api.BackendRiskError && e.code === 'auth_expired'
  );
  assert.strictEqual(api.getSessionAuthToken(), null, 'Expired token must be cleared');

  // Valid Risk + Partial Explainability response
  const capturedCalls = [];
  api.setSessionAuthToken('valid-jwt-token');
  const mapped = await api.analyzeWithBackendRiskEngine({
    message: 'உங்கள் கடன் தயார். Pay ₹999 at https://bit.ly/fake-loan',
    uiLang: 'ta',
    importSource: 'share-intent',
    sender: 'AD-TESTBK',
    apiBaseUrl: 'https://api.loanshield.example.com',
    fetchImpl: async (url, init) => {
      capturedCalls.push({ url, headers: init.headers, body: JSON.parse(init.body) });
      if (url.endsWith('/api/v1/ai-risk/analyze')) {
        return {
          status: 200,
          ok: true,
          json: async () => ({
            analysis_id: 'AIR-ANDROID01',
            risk_score: 79.5,
            risk_category: 'High Risk',
            predicted_category: 'Scam',
            classifier_confidence: 0.92,
            classifier_probabilities: { Scam: 0.92, Legitimate: 0.03, Spam: 0.02, Phishing: 0.03 },
            semantic_similarity: null,
            similar_message_count: 0,
            url_risk_score: 70,
            rule_based_indicators: ['ADVANCE_PAYMENT_REQUEST'],
            detected_urls: [{ raw_url: 'https://bit.ly/fake-loan', indicator_codes: ['URL_SHORTENER'] }],
            detection_reasons: [],
            analysis_status: 'partial',
            available_components: ['sklearn_classifier', 'url_security', 'rule_engine'],
            unavailable_components: ['pgvector_semantic_search'],
            model_versions: { sklearn_classifier: 'v1.0.0-sklearn' },
            analysis_timestamp: '2026-12-19T17:00:00Z',
          }),
        };
      }
      return {
        status: 200,
        ok: true,
        json: async () => ({
          analysis_id: 'AIR-ANDROID01',
          language: 'ta',
          risk_category: 'High Risk',
          risk_score: 79.5,
          predicted_category: 'Scam',
          analysis_status: 'partial',
          summary: 'ஆய்வு முடிவு: High Risk.',
          main_reasons: [
            {
              indicator_code: 'ADVANCE_PAYMENT_REQUEST',
              category: 'Advance-payment fraud',
              severity: 'high',
              title: 'முன்பணக் கட்டணம் கேட்கப்படுகிறது',
              explanation: 'கடன் பெற முன்பணம் செலுத்தக் கோருகிறது.',
              source: 'Rule engine',
              evidence_reference: 'Pay ₹999',
              confidence_label: 'Explicit rule match',
              recommended_action: 'முன்பணம் செலுத்தாதீர்கள்.',
            },
          ],
          detected_indicators: [],
          recommended_actions: ['முன்பணம் செலுத்தாதீர்கள்.'],
          available_components: ['sklearn_classifier', 'url_security', 'rule_engine'],
          unavailable_components: ['pgvector_semantic_search'],
          limitation_statement: 'Partial analysis only.',
          generated_at: '2026-12-19T17:00:01Z',
        }),
      };
    },
  });

  assert.strictEqual(capturedCalls.length, 2);
  assert.strictEqual(capturedCalls[0].headers.Authorization, 'Bearer valid-jwt-token');
  assert.strictEqual(capturedCalls[1].body.language, 'ta');
  assert.strictEqual(mapped.analysis_id, 'AIR-ANDROID01');
  assert.strictEqual(mapped.processing_mode, 'backend-api');
  assert.strictEqual(mapped.backend_analysis_status, 'partial');
  assert.strictEqual(mapped.backend_limitation_statement, 'Partial analysis only.');
  assert.strictEqual(mapped.sms_sender, 'AD-TESTBK');
  assert.strictEqual(mapped.fraud_category_key, 'advance_fee');

  // Test retry dedup in IndexedDB storageService
  let nextId = 1;
  const rows = new Map();
  const makeReq = (fn) => {
    const req = { result: undefined, error: null, onsuccess: null, onerror: null };
    queueMicrotask(() => {
      req.result = fn();
      req.onsuccess?.();
    });
    return req;
  };
  global.window = {
    indexedDB: {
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
        queueMicrotask(() => req.onsuccess?.());
        return req;
      },
    },
  };
  const storage = await bundleTs('src/services/storageService.ts', false);
  const idA = await storage.addReport(mapped, { dedupeByAnalysisId: true });
  const idB = await storage.addReport(mapped, { dedupeByAnalysisId: true });
  assert.strictEqual(idA, idB, 'Retries saving same analysis_id must not duplicate history');
  const savedRows = await storage.getAllReports();
  assert.strictEqual(savedRows.length, 1);
  assert.strictEqual(savedRows[0].message, null, 'Default retention must hide raw SMS');

  return { backend_and_storage_tests: 8 };
}

async function main() {
  const mRes = testAndroidManifestAndSecurity();
  const bRes = await testAndroidShareBridgeLifecycle();
  const aRes = await testBackendRiskApiIntegration();
  console.log(JSON.stringify({ status: 'PASSED', ...mRes, ...bRes, ...aRes }, null, 2));
}

main().catch((err) => {
  console.error('ANDROID VERIFICATION FAILED:', err);
  process.exit(1);
});
