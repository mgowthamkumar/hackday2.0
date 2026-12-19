/**
 * Exact TypeScript reproduction of:
 * 1) ml/preprocessing/normalize.py (normalize_for_model)
 * 2) sklearn.feature_extraction.text.TfidfVectorizer(
 *      analyzer="char_wb", ngram_range=(2, 5), sublinear_tf=True, lowercase=True, norm="l2"
 *    )
 */

export interface TokenizerVocabConfig {
  model_version: string;
  analyzer: string;
  ngram_range: [number, number];
  lowercase: boolean;
  sublinear_tf: boolean;
  norm: string;
  num_features: number;
  classes: string[];
  vocabulary: Record<string, number>;
  idf: number[];
}

export interface ModelMetadata {
  model_name: string;
  model_version: string;
  architecture: string;
  classes: string[];
  num_features: number;
  confidence_threshold: number;
  onnx_input_name: string;
  onnx_input_shape: [string | number, number];
  onnx_input_dtype: string;
  onnx_outputs: string[];
  onnx_file?: string;
  tokenizer_file?: string;
  onnx_size_kb?: number;
  supported_languages: string[];
}

const TANGLISH_TOKEN_MAP: Record<string, string> = {
  ungal: 'your',
  unga: 'your',
  kadan: 'loan',
  aagiduchu: 'approved',
  samdiyom: 'approved',
  sammadi: 'approved',
  udane: 'immediately',
  ippove: 'immediately',
  seekiram: 'quickly',
  pannunga: 'do',
  pannu: 'do',
  anuppunga: 'send',
  anuppu: 'send',
  anup: 'send',
  sollunga: 'tell',
  kattanam: 'fee',
  katnam: 'fee',
  panam: 'money',
  kattunga: 'pay',
  thadai: 'blocked',
  aagum: 'will',
  irundhu: 'from',
  kidaikkum: 'available',
  vanakkam: 'hello',
  venumna: 'if needed',
  mudhal: 'advance',
  pera: 'receive',
  nimishathula: 'minutes',
  paperwork: 'documents',
  illamal: 'without',
};

const HINGLISH_TOKEN_MAP: Record<string, string> = {
  aapka: 'your',
  aapko: 'you',
  turant: 'immediately',
  abhi: 'now',
  jaldi: 'quickly',
  paisa: 'money',
  paise: 'money',
  bhejo: 'send',
  bhejein: 'send',
  bharo: 'pay',
  bharein: 'pay',
  khata: 'account',
  band: 'blocked',
  manzoor: 'approved',
  bina: 'without',
  kagaz: 'documents',
  batao: 'tell',
  batayein: 'tell',
};

const INDIC_PHRASE_HINTS: Array<[RegExp, string]> = [
  [
    /(प्रोसेसिंग\s*फ़ीस|प्रोसेसिंग\s*फीस|अग्रिम\s*शुल्क|पंजीकरण\s*फ़ीस|वेरिफिकेशन\s*चार्ज|फ़ीस|फीस|शुल्क|चार्ज)/,
    ' processing fee advance ',
  ],
  [/(ओटीपी|यूपीआई\s*पिन|एटीएम\s*पिन|पिन|पासवर्ड)/, ' otp pin '],
  [
    /(आधार|पैन\s*कार्ड|पैन\s*नंबर|बैंक\s*विवरण|बैंक\s*स्टेटमेंट|खाता\s*संख्या|केवाईसी\s*दस्तावेज़)/,
    ' aadhaar pan kyc bank details ',
  ],
  [
    /(आरबीआई|बैंक\s*अधिकारी|सरकारी\s*योजना|सरकारी\s*ऋण|आधिकारिक\s*सूचना|खाता\s*बंद)/,
    ' official rbi notice account blocked ',
  ],
  [
    /(बिना\s*दस्तावेज़|बिना\s*कागज़ात|बिना\s*सिबिल|गारंटीड|पक्का\s*लोन|मंज़ूर)/,
    ' guaranteed approved without documents ',
  ],
  [
    /(तुरंत|जल्दी|आखिरी\s*मौका|केवल\s*आज|सीमित\s*समय|शून्य\s*ब्याज)/,
    ' urgent limited offer today only zero interest ',
  ],
  [/(लिंक|क्लिक\s*करें|डाउनलोड)/, ' link click '],
  [
    /(आधिकारिक\s*बैंक|बैंक\s*शाखा|नियमित\s*जाँच|पहले\s*कोई\s*फ़ीस\s*नहीं)/,
    ' official branch no advance fee ',
  ],
  [/(செயல்பாட்டு\s*கட்டணம்|முன்பணக்\s*கட்டணம்|முன்பணம்|கட்டணம்)/, ' processing fee advance '],
  [/(ஓடிபி|பின்\s*எண்|கடவுச்சொல்)/, ' otp pin '],
  [/(ஆதார்|பான்\s*கார்டு|வங்கி\s*அறிக்கை|வங்கி\s*விவரம்)/, ' aadhaar pan bank details '],
  [
    /(ஆர்பிஐ|வங்கி\s*அதிகாரி|கணக்கு\s*தடை|கணக்கு\s*முடக்கப்படும்)/,
    ' official rbi notice account blocked ',
  ],
];

const URL_RE =
  /(https?:\/\/\S+|www\.\S+|\b[a-z0-9-]+\.(?:tk|ml|ga|cf|gq|xyz|loan|click|top|com|in|org|net)(?:\/\S*)?)/gi;
const SHORTENER_RE = /\b(bit\.ly|tinyurl\.com|cutt\.ly|shorturl\.at|goo\.gl|t\.co)\b/gi;
const CURRENCY_RE = /(?:₹|rs\.?|inr)\s*[\d,]+(?:\s*(?:lakh|lakhs|crore|crores))?/gi;

export function normalizeTanglish(text: string): string {
  const tokens: string[] = [];
  for (const word of text.split(/\s+/)) {
    if (!word) continue;
    const clean = word.replace(/[^\p{L}\p{N}_]/gu, '').toLowerCase();
    const mapped = TANGLISH_TOKEN_MAP[clean];
    tokens.push(mapped ? `${word} ${mapped}` : word);
  }
  return tokens.join(' ');
}

export function normalizeHinglish(text: string): string {
  const tokens: string[] = [];
  for (const word of text.split(/\s+/)) {
    if (!word) continue;
    const clean = word.replace(/[^\p{L}\p{N}_]/gu, '').toLowerCase();
    const mapped = HINGLISH_TOKEN_MAP[clean];
    tokens.push(mapped ? `${word} ${mapped}` : word);
  }
  return tokens.join(' ');
}

export function normalizeForModel(text: string): string {
  const collapsed = (text || '').trim().replace(/\s+/g, ' ');
  if (!collapsed) return '';
  let enriched = normalizeHinglish(normalizeTanglish(collapsed));
  for (const [pattern, hint] of INDIC_PHRASE_HINTS) {
    if (pattern.test(collapsed)) {
      enriched = `${enriched} ${hint}`;
    }
  }
  enriched = enriched.replace(SHORTENER_RE, ' __SHORTENER_URL__ ');
  enriched = enriched.replace(URL_RE, ' __URL__ ');
  enriched = enriched.replace(CURRENCY_RE, ' __MONEY__ ');
  return enriched.replace(/\s+/g, ' ').trim();
}

/**
 * Exact reproduction of sklearn's _VectorizerMixin._char_wb_ngrams
 */
export function extractCharWbNgrams(
  textDocument: string,
  minN: number,
  maxN: number,
  lowercase = true
): string[] {
  const doc = (lowercase ? textDocument.toLowerCase() : textDocument).replace(/\s\s+/g, ' ');
  const ngrams: string[] = [];

  for (const rawWord of doc.trim().split(/\s+/)) {
    if (!rawWord) continue;
    // Use Unicode code points to match Python str indexing identically
    const chars = Array.from(` ${rawWord} `);
    const wLen = chars.length;

    for (let n = minN; n <= maxN; n++) {
      let offset = 0;
      ngrams.push(chars.slice(offset, offset + n).join(''));
      while (offset + n < wLen) {
        offset += 1;
        ngrams.push(chars.slice(offset, offset + n).join(''));
      }
      if (offset === 0) {
        break;
      }
    }
  }
  return ngrams;
}

/**
 * Vectorize raw text into the exact Float32Array expected by loanshield_classifier.onnx.
 */
export function vectorizeText(
  rawText: string,
  vocabConfig: TokenizerVocabConfig
): Float32Array {
  const normalized = normalizeForModel(rawText);
  const [minN, maxN] = vocabConfig.ngram_range;
  const ngrams = extractCharWbNgrams(normalized, minN, maxN, vocabConfig.lowercase);

  const counts = new Map<number, number>();
  const vocab = vocabConfig.vocabulary;
  for (const gram of ngrams) {
    const idx = vocab[gram];
    if (idx !== undefined) {
      counts.set(idx, (counts.get(idx) ?? 0) + 1);
    }
  }

  const vec = new Float32Array(vocabConfig.num_features);
  let sumSq = 0;

  for (const [idx, count] of counts.entries()) {
    const tf = vocabConfig.sublinear_tf ? 1.0 + Math.log(count) : count;
    const weighted = tf * vocabConfig.idf[idx];
    vec[idx] = weighted;
    sumSq += weighted * weighted;
  }

  if (vocabConfig.norm === 'l2' && sumSq > 0) {
    const invNorm = 1.0 / Math.sqrt(sumSq);
    for (const idx of counts.keys()) {
      vec[idx] *= invNorm;
    }
  }

  return vec;
}
