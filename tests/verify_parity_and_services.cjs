/**
 * Verifies:
 * 1) Exact TypeScript TF-IDF feature parity against Python reference vectors
 * 2) Exact ONNX Runtime WASM (onnxruntime-web) prediction & probability parity
 * 3) Local URL inspection structural checks across all required URL categories
 */

const fs = require('fs');
const path = require('path');
const { pathToFileURL } = require('url');
const assert = require('assert');
const esbuild = require('esbuild');

const ROOT = process.cwd();
const REFS_PATH =
  process.env.PARITY_REFS || path.join(ROOT, 'tests', 'python_parity_refs.json');

function bundleTs(tsFile) {
  const out = esbuild.buildSync({
    entryPoints: [path.join(ROOT, tsFile)],
    bundle: true,
    write: false,
    format: 'cjs',
    platform: 'node',
    define: { 'import.meta.env': '{}' },
  });
  const mod = { exports: {} };
  const fn = new Function('exports', 'require', 'module', out.outputFiles[0].text);
  fn(mod.exports, require, mod);
  return mod.exports;
}

async function main() {
  const preproc = bundleTs('src/services/onnxPreprocessing.ts');
  const linkSvc = bundleTs('src/services/linkInspectorService.ts');

  const vocab = JSON.parse(
    fs.readFileSync(path.join(ROOT, 'public/models/tokenizer_vocab.json'), 'utf8')
  );
  const metadata = JSON.parse(
    fs.readFileSync(path.join(ROOT, 'public/models/model_metadata.json'), 'utf8')
  );
  const modelBytes = fs.readFileSync(
    path.join(ROOT, 'public/models/loanshield_classifier.onnx')
  );

  // Load onnxruntime-web WASM runtime
  const ort = require('onnxruntime-web/wasm');
  ort.env.wasm.numThreads = 1;
  ort.env.wasm.wasmPaths = pathToFileURL(path.join(ROOT, 'public', 'ort') + path.sep).href;

  const tLoad0 = performance.now();
  const session = await ort.InferenceSession.create(modelBytes, {
    executionProviders: ['wasm'],
  });
  const loadMs = performance.now() - tLoad0;

  const refs = JSON.parse(fs.readFileSync(REFS_PATH, 'utf8'));

  let maxFeatureDiff = 0;
  let maxNormDiff = 0;
  let maxProbDiff = 0;
  let categoryMatches = 0;
  let totalInferMs = 0;

  for (const ref of refs) {
    const tsNorm = preproc.normalizeForModel(ref.text);
    assert.strictEqual(
      tsNorm,
      ref.normalized,
      `Normalized text mismatch on ${ref.id}:\nTS: ${tsNorm}\nPY: ${ref.normalized}`
    );

    const vec = preproc.vectorizeText(ref.text, vocab);
    assert.strictEqual(vec.length, ref.num_features, 'Feature dimension mismatch');

    const tsNonZero = [];
    let sumSq = 0;
    for (let i = 0; i < vec.length; i++) {
      if (vec[i] !== 0) {
        tsNonZero.push(i);
        sumSq += vec[i] * vec[i];
      }
    }
    const tsL2 = Math.sqrt(sumSq);
    maxNormDiff = Math.max(maxNormDiff, Math.abs(tsL2 - ref.l2_norm));

    assert.deepStrictEqual(
      tsNonZero,
      ref.nonzero_indices,
      `Non-zero indices mismatch on ${ref.id}`
    );

    for (let k = 0; k < ref.nonzero_indices.length; k++) {
      const idx = ref.nonzero_indices[k];
      const diff = Math.abs(vec[idx] - ref.nonzero_values[k]);
      maxFeatureDiff = Math.max(maxFeatureDiff, diff);
      assert(diff < 1e-4, `TF-IDF value diff too high on ${ref.id} idx=${idx}: ${diff}`);
    }

    // Run ONNX Runtime WASM inference
    const t0 = performance.now();
    const inputTensor = new ort.Tensor('float32', vec, [1, vocab.num_features]);
    const outputs = await session.run({ [metadata.onnx_input_name]: inputTensor });
    totalInferMs += performance.now() - t0;

    const probs = Array.from(outputs[metadata.onnx_outputs[1]].data);
    let bestIdx = 0;
    for (let i = 1; i < probs.length; i++) {
      if (probs[i] > probs[bestIdx]) bestIdx = i;
    }
    const predCat =
      probs[bestIdx] < metadata.confidence_threshold
        ? 'unclassified'
        : vocab.classes[bestIdx];

    assert.strictEqual(
      predCat,
      ref.predicted_category,
      `ONNX category mismatch on ${ref.id}: TS=${predCat} vs PY=${ref.predicted_category}`
    );
    categoryMatches++;

    vocab.classes.forEach((cls, i) => {
      const pDiff = Math.abs(probs[i] - ref.probabilities[cls]);
      maxProbDiff = Math.max(maxProbDiff, pDiff);
      assert(pDiff < 1e-3, `Prob diff too high on ${ref.id} (${cls}): ${pDiff}`);
    });
  }

  // URL Inspection checks
  const urlTests = [
    ['https://www.rbi.org.in/', 'low'],
    ['http://bit.ly/instant-loan-claim', 'medium'],
    ['http://192.168.1.45/loan-update?id=99', 'high'],
    ['http://sbi-loan-verify-kyc.tk/login', 'high'],
    ['http://user@sbi.evil.com/verify', 'high'],
    ['https://verify.account.example.com/kyc', 'low'],
    ['not a valid url', 'invalid'],
    ['', 'empty'],
  ];

  const urlResults = [];
  for (const [u, expected] of urlTests) {
    const res = linkSvc.inspectUrl(u);
    if (expected === 'invalid' || expected === 'empty') {
      assert.strictEqual(res.errorKey, expected, `URL errorKey mismatch for "${u}"`);
      urlResults.push({ url: u || '(empty)', status: res.errorKey });
    } else {
      assert(res.result, `Expected inspection result for ${u}`);
      assert.strictEqual(
        res.result.risk_level,
        expected,
        `URL risk mismatch for ${u}: got ${res.result.risk_level} (${res.result.risk_score})`
      );
      urlResults.push({
        url: u,
        risk: res.result.risk_level,
        score: res.result.risk_score,
        warnings: res.result.warnings.length,
      });
    }
  }

  console.log(
    JSON.stringify(
      {
        status: 'PASSED',
        cases_tested: refs.length,
        category_matches: categoryMatches,
        max_tfidf_value_diff: Number(maxFeatureDiff.toExponential(3)),
        max_l2_norm_diff: Number(maxNormDiff.toExponential(3)),
        max_onnx_prob_diff: Number(maxProbDiff.toExponential(3)),
        wasm_model_load_ms: Math.round(loadMs * 100) / 100,
        avg_wasm_inference_ms: Math.round((totalInferMs / refs.length) * 100) / 100,
        url_tests_passed: urlResults.length,
      },
      null,
      2
    )
  );
}

main().catch((err) => {
  console.error('PARITY TEST FAILED:', err);
  process.exit(1);
});
