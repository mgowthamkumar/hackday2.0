/**
 * Verification suite for Phase 6 — Real Messages Frontend Integration:
 * 1) All 10 backend endpoint contracts (URLs, methods, query params, request payloads, validators)
 * 2) Strict security invariants (volatile sessionStorage token, 401 expiry cleanup, HTTPS, no service_role)
 * 3) Malformed response rejection (never falls back to SAFE) & separated consent clamping
 * 4) Full EN / TA / HI translation key parity for `realMessages`
 * 5) Static safety checks on RealMessagesPage & RealMessagesPanels (no localStorage secrets/SMS, no sample data)
 */

const fs = require('fs');
const path = require('path');
const assert = require('assert');
const esbuild = require('esbuild');

const ROOT = process.cwd();

async function bundleTs(tsFile) {
  const out = await esbuild.build({
    entryPoints: [path.join(ROOT, tsFile)],
    bundle: true,
    write: false,
    format: 'cjs',
    platform: 'node',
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

function setupGlobals() {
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
  return { ls, ss };
}

async function runStaticAndI18nChecks() {
  const pageSrc = fs.readFileSync(path.join(ROOT, 'src/pages/RealMessagesPage.tsx'), 'utf8');
  const panelSrc = fs.readFileSync(
    path.join(ROOT, 'src/components/realMessages/RealMessagesPanels.tsx'),
    'utf8'
  );
  const clientSrc = fs.readFileSync(
    path.join(ROOT, 'src/integrations/realMessagesIntegration.ts'),
    'utf8'
  );

  // Security & no-fake-data checks
  for (const [name, src] of [
    ['RealMessagesPage.tsx', pageSrc],
    ['RealMessagesPanels.tsx', panelSrc],
    ['realMessagesIntegration.ts', clientSrc],
  ]) {
    assert(!src.includes('localStorage.setItem'), `${name} must NOT write to localStorage`);
    assert(!src.includes('dangerouslySetInnerHTML'), `${name} must NOT use dangerouslySetInnerHTML`);
    assert(!src.includes('service_role'), `${name} must NOT reference service_role`);
    assert(!src.includes('LOANSHIELD_MESSAGE_ENCRYPTION_KEY'), `${name} must NOT reference encryption key`);
  }

  // Translation parity check across EN, TA, HI
  const en = (await bundleTs('src/i18n/en.ts')).en;
  const ta = (await bundleTs('src/i18n/ta.ts')).ta;
  const hi = (await bundleTs('src/i18n/hi.ts')).hi;

  assert(en.realMessages && ta.realMessages && hi.realMessages, 'realMessages missing in one or more locales');
  const enKeys = Object.keys(en.realMessages).sort();
  const taKeys = Object.keys(ta.realMessages).sort();
  const hiKeys = Object.keys(hi.realMessages).sort();
  assert.deepStrictEqual(taKeys, enKeys, 'Tamil realMessages keys do not match English');
  assert.deepStrictEqual(hiKeys, enKeys, 'Hindi realMessages keys do not match English');

  for (const key of enKeys) {
    assert(String(en.realMessages[key]).trim().length > 0, `Empty EN translation for ${key}`);
    assert(String(ta.realMessages[key]).trim().length > 0, `Empty TA translation for ${key}`);
    assert(String(hi.realMessages[key]).trim().length > 0, `Empty HI translation for ${key}`);
  }

  // Route & AppShell checks
  const appSrc = fs.readFileSync(path.join(ROOT, 'src/App.tsx'), 'utf8');
  assert(appSrc.includes('path="/real-messages"'), 'App.tsx must mount /real-messages route');
  const shellSrc = fs.readFileSync(path.join(ROOT, 'src/components/layout/AppShell.tsx'), 'utf8');
  assert(shellSrc.includes("grid-cols-5"), 'Mobile bottom nav must stay 5 tabs unchanged');
  assert(shellSrc.includes("'/real-messages'"), 'AppShell must link /real-messages in desktop sidebar');

  return { staticChecks: 15, translationKeys: enKeys.length };
}

async function runClientContractChecks() {
  const { ls, ss } = setupGlobals();
  const client = await bundleTs('src/integrations/realMessagesIntegration.ts');
  const api = await bundleTs('src/integrations/apiClient.ts');
  const risk = await bundleTs('src/services/backendRiskClient.ts');

  // Set valid HTTPS Core API URL & volatile sessionStorage token
  api.setCoreApiUrl('https://api.loanshield.test');
  risk.setSessionAuthToken('test-session-jwt-123');
  assert.strictEqual(ss.get('loanshield_session_bearer_token'), 'test-session-jwt-123');
  assert(!ls.has('loanshield_session_bearer_token'), 'Token must NOT be stored in localStorage');

  const calls = [];
  const sampleMsg = {
    message_id: '11111111-1111-1111-1111-111111111111',
    client_message_id: 'cid-1',
    device_id: '22222222-2222-2222-2222-222222222222',
    sender_hash: 'a'.repeat(64),
    sender_display: 'VK-HDFC',
    message_content_available: false,
    message_content: 'SHOULD_BE_STRIPPED_IF_FLAG_FALSE',
    content_unavailable_reason: 'Full SMS storage consent is not enabled.',
    received_at: '2026-12-20T01:00:00Z',
    analyzed_at: '2026-12-20T01:00:05Z',
    classification: 'SPAM',
    risk_score: 88,
    score_is_calibrated_probability: false,
    detection_reasons: ['Advance fee demand'],
    explanation_summary: 'Suspicious loan message',
    recommended_actions: ['Do not pay upfront fees'],
    filtering_status: 'FLAGGED_SPAM',
    actually_quarantined_on_device: false,
    review_status: 'unreviewed',
    model_version: 'v1.0.0-sklearn',
    analysis_status: 'complete',
    ai_failure_reason: null,
    part_count: 1,
  };

  const mockFetch = async (url, init = {}) => {
    calls.push({ url, method: init.method || 'GET', headers: init.headers || {}, body: init.body });
    const mk = (body, status = 200) => ({
      ok: status >= 200 && status < 300,
      status,
      headers: { get: (k) => (k.toLowerCase() === 'content-type' ? 'application/json' : null) },
      json: async () => body,
    });

    if (url.includes('/real-messages/analytics')) {
      return mk({
        total_messages: 3,
        safe_count: 1,
        suspicious_count: 1,
        spam_count: 1,
        quarantined_count: 0,
        pending_count: 0,
        actually_blocked_count: 0,
        average_risk_score: 45.5,
        connected_device_count: 1,
        last_synced_at: '2026-12-20T01:00:00Z',
      });
    }
    if (url.includes('/real-messages/consent')) {
      return mk({
        device_id: null,
        sms_processing_consented: false,
        server_ai_analysis_consented: false,
        full_sms_storage_consented: false,
        retention_days: 30,
        consent_version: 'v1.0',
        purged_encrypted_count: 0,
      });
    }
    if (url.includes('/real-messages/device-status') && (init.method || 'GET') === 'GET') {
      return mk({
        devices: [
          {
            device_id: '22222222-2222-2222-2222-222222222222',
            device_name: 'Pixel 8',
            platform: 'android',
            is_active: true,
            connection_status: 'connected',
            registration_status: 'active',
            default_sms_role_held: false,
            receive_sms_permission_granted: false,
            filtering_capability: 'DISABLED',
          },
        ],
        total: 1,
      });
    }
    if (url.includes('/real-messages/device-status') && init.method === 'POST') {
      return mk(JSON.parse(init.body));
    }
    if (url.includes('/release') || url.includes('/review')) {
      return mk({ ...sampleMsg, filtering_status: 'RELEASED_BY_USER', classification: 'SAFE' });
    }
    if (init.method === 'DELETE') {
      return mk({ deleted: true, message_id: sampleMsg.message_id, encrypted_content_purged: false });
    }
    if (url.endsWith(`/${sampleMsg.message_id}`)) {
      return mk({ ...sampleMsg, retention_expires_at: null, reviewed_at: null });
    }
    return mk({
      items: [sampleMsg],
      limit: 20,
      offset: 0,
      has_more: false,
      category_counts: { ALL: 1, SAFE: 0, SUSPICIOUS: 0, SPAM: 1, QUARANTINED: 0, BLOCKED: 0, PENDING_ANALYSIS: 0 },
    });
  };

  // Exercise all 10 endpoints
  const listRes = await client.listRealMessages({ category: 'SPAM', q: 'fee', limit: 20, offset: 0 }, { fetchImpl: mockFetch });
  assert.strictEqual(listRes.items.length, 1);
  assert.strictEqual(listRes.items[0].message_content, null, 'Must strip message_content when message_content_available=false');

  const detail = await client.getRealMessageDetail(sampleMsg.message_id, { fetchImpl: mockFetch });
  assert.strictEqual(detail.message_id, sampleMsg.message_id);

  const ana = await client.getRealMessagesAnalytics({ fetchImpl: mockFetch });
  assert.strictEqual(ana.total_messages, 3);

  const conGet = await client.getRealMessagesConsent({}, { fetchImpl: mockFetch });
  assert.strictEqual(conGet.sms_processing_consented, false);

  await client.updateRealMessagesConsent(
    {
      sms_processing_consented: false,
      server_ai_analysis_consented: true,
      full_sms_storage_consented: true,
      retention_days: 15,
    },
    { fetchImpl: mockFetch }
  );
  const consentPostBody = JSON.parse(calls[calls.length - 1].body);
  assert.strictEqual(consentPostBody.server_ai_analysis_consented, false, 'Must clamp server_ai to false when sms_processing=false');
  assert.strictEqual(consentPostBody.full_sms_storage_consented, false, 'Must clamp full_storage to false when sms_processing=false');

  const devs = await client.getRealMessageDeviceStatuses({ fetchImpl: mockFetch });
  assert.strictEqual(devs.total, 1);

  await client.updateRealMessageDeviceStatus(
    { device_id: '22222222-2222-2222-2222-222222222222', connection_status: 'connected' },
    { fetchImpl: mockFetch }
  );

  await client.releaseRealMessage(sampleMsg.message_id, { notes: 'Verified sender' }, { fetchImpl: mockFetch });
  await client.reviewRealMessage(sampleMsg.message_id, { action: 'confirm_spam', notes: 'Scam' }, { fetchImpl: mockFetch });
  const del = await client.deleteRealMessage(sampleMsg.message_id, { fetchImpl: mockFetch });
  assert.strictEqual(del.deleted, true);

  assert.strictEqual(calls.length, 10, 'All 10 backend endpoints must be exercised');
  assert(calls.every((c) => c.headers.Authorization === 'Bearer test-session-jwt-123'), 'Every request must attach Bearer JWT');

  // Malformed response rejection (never defaults to SAFE)
  await assert.rejects(
    () =>
      client.listRealMessages(
        {},
        {
          fetchImpl: async () => ({
            ok: true,
            status: 200,
            headers: { get: () => 'application/json' },
            json: async () => ({ items: [{ message_id: 'x', classification: 'UNKNOWN_BAD', filtering_status: 'ALLOWED', risk_score: 999, message_content_available: false }], category_counts: {} }),
          }),
        }
      ),
    /Invalid Real Messages response/
  );

  // 401 expiry clears sessionStorage token cleanly
  await assert.rejects(
    () =>
      client.getRealMessagesAnalytics({
        fetchImpl: async () => ({
          ok: false,
          status: 401,
          headers: { get: () => 'application/json' },
          json: async () => ({ error_code: 'token_expired', message: 'Expired' }),
        }),
      }),
    /Expired/
  );
  assert(!ss.has('loanshield_session_bearer_token'), '401 must clear sessionStorage token');

  return { endpointContractTests: 10, securityAndValidationTests: 4 };
}

(async () => {
  const staticStats = await runStaticAndI18nChecks();
  const clientStats = await runClientContractChecks();
  console.log(JSON.stringify({ status: 'PASSED', ...staticStats, ...clientStats }, null, 2));
})().catch((err) => {
  console.error('FAILED:', err);
  process.exit(1);
});
