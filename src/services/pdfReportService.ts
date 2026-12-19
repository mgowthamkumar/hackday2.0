import { jsPDF } from 'jspdf';
import {
  AnalysisResult,
  LinkInspectionResult,
  RiskLevel,
  UILanguage,
} from '../types/analysis';
import { TranslationDictionary } from '../i18n/types';
import { extractUrlsFromText, inspectUrl } from './linkInspectorService';
import { formatDateTime } from '../utils/formatters';
import { Capacitor } from '@capacitor/core';
import { savePdfOnAndroid } from './androidPdfBridge';

interface RgbTuple {
  r: number;
  g: number;
  b: number;
}

const COLORS = {
  ivory: { r: 248, g: 246, b: 239 },
  surface: { r: 255, g: 255, b: 255 },
  cream: { r: 234, g: 226, b: 211 },
  creamSoft: { r: 244, g: 239, b: 230 },
  sage: { r: 135, g: 169, b: 107 },
  sageTint: { r: 220, g: 229, b: 210 },
  sageDarkText: { r: 48, g: 64, b: 36 },
  walnut: { r: 90, g: 62, b: 43 },
  ink: { r: 37, g: 42, b: 34 },
  muted: { r: 86, g: 94, b: 83 },
  border: { r: 216, g: 207, b: 194 },
  amber: { r: 213, g: 133, b: 31 },
  amberTint: { r: 253, g: 243, b: 227 },
  amberText: { r: 143, g: 83, b: 9 },
  danger: { r: 199, g: 71, b: 59 },
  dangerTint: { r: 253, g: 236, b: 236 },
  dangerText: { r: 165, g: 43, b: 33 },
} satisfies Record<string, RgbTuple>;

const PAGE_W = 210;
const PAGE_H = 297;
const MARGIN_X = 16;
const CONTENT_W = PAGE_W - MARGIN_X * 2;
const TOP_START_Y = 18;
const BOTTOM_LIMIT_Y = PAGE_H - 20;

export interface PdfExportOptions {
  uiLang: UILanguage;
  t: TranslationDictionary;
}

export interface GeneratedPdfResult {
  blob: Blob;
  filename: string;
}

function getRiskPalette(level: RiskLevel): {
  label: string;
  accent: RgbTuple;
  fill: RgbTuple;
  text: RgbTuple;
} {
  if (level === 'high') {
    return {
      label: 'High Risk',
      accent: COLORS.danger,
      fill: COLORS.dangerTint,
      text: COLORS.dangerText,
    };
  }
  if (level === 'medium') {
    return {
      label: 'Medium Risk',
      accent: COLORS.amber,
      fill: COLORS.amberTint,
      text: COLORS.amberText,
    };
  }
  return {
    label: 'Low Risk',
    accent: COLORS.sage,
    fill: COLORS.sageTint,
    text: COLORS.sageDarkText,
  };
}

function formatDateSegment(iso?: string): string {
  const d = iso ? new Date(iso) : new Date();
  if (Number.isNaN(d.getTime())) {
    return new Date().toISOString().slice(0, 10);
  }
  const yyyy = d.getFullYear();
  const mm = String(d.getMonth() + 1).padStart(2, '0');
  const dd = String(d.getDate()).padStart(2, '0');
  return `${yyyy}-${mm}-${dd}`;
}

export function buildPdfFilename(record: AnalysisResult): string {
  const datePart = formatDateSegment(record.analyzed_at || record.saved_at);
  const rawId = (record.analysis_id || 'LS-REPORT').replace(/[^A-Za-z0-9_-]/g, '');
  const numericSuffix =
    record.id != null && !rawId.endsWith(`-${record.id}`) ? `-${record.id}` : '';
  return `LoanShield_Analysis_Report_${datePart}_${rawId}${numericSuffix}.pdf`;
}

function normalizeWinAnsi(input: string): string {
  return input
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u2013\u2014]/g, '-')
    .replace(/\u2022/g, '*')
    .replace(/\u2026/g, '...');
}

function hasNonWinAnsi(input: string): boolean {
  const normalized = normalizeWinAnsi(input);
  for (let i = 0; i < normalized.length; i += 1) {
    const code = normalized.charCodeAt(i);
    const allowed =
      code === 9 ||
      code === 10 ||
      code === 13 ||
      (code >= 32 && code <= 126) ||
      (code >= 160 && code <= 255);
    if (!allowed) return true;
  }
  return false;
}

function createShieldLogoDataUrl(): string | null {
  if (typeof document === 'undefined') return null;
  try {
    const canvas = document.createElement('canvas');
    canvas.width = 128;
    canvas.height = 128;
    const ctx = canvas.getContext('2d');
    if (!ctx) return null;

    // Rounded square Walnut Brown badge matching public/icon.svg
    ctx.fillStyle = '#5A3E2B';
    ctx.beginPath();
    const r = 24;
    ctx.moveTo(r, 0);
    ctx.lineTo(128 - r, 0);
    ctx.quadraticCurveTo(128, 0, 128, r);
    ctx.lineTo(128, 128 - r);
    ctx.quadraticCurveTo(128, 128, 128 - r, 128);
    ctx.lineTo(r, 128);
    ctx.quadraticCurveTo(0, 128, 0, 128 - r);
    ctx.lineTo(0, r);
    ctx.quadraticCurveTo(0, 0, r, 0);
    ctx.closePath();
    ctx.fill();

    // Inner shield matching public/icon.svg
    ctx.beginPath();
    ctx.moveTo(64, 22);
    ctx.lineTo(98, 36);
    ctx.lineTo(98, 63);
    ctx.bezierCurveTo(98, 84, 83, 100, 64, 108);
    ctx.bezierCurveTo(45, 100, 30, 84, 30, 63);
    ctx.lineTo(30, 36);
    ctx.closePath();
    ctx.fillStyle = 'rgba(135, 169, 107, 0.18)';
    ctx.fill();
    ctx.lineWidth = 5;
    ctx.strokeStyle = '#87A96B';
    ctx.lineJoin = 'round';
    ctx.stroke();

    // Checkmark
    ctx.beginPath();
    ctx.moveTo(49, 64);
    ctx.lineTo(59, 75);
    ctx.lineTo(80, 52);
    ctx.lineWidth = 6.5;
    ctx.strokeStyle = '#F5F0E6';
    ctx.lineCap = 'round';
    ctx.lineJoin = 'round';
    ctx.stroke();

    return canvas.toDataURL('image/png');
  } catch {
    return null;
  }
}

function renderUnicodeBlockToPng(params: {
  text: string;
  widthMm: number;
  fontSizePt: number;
  bold?: boolean;
  colorHex: string;
  lineHeightMultiplier?: number;
}): { dataUrl: string; heightMm: number } | null {
  if (typeof document === 'undefined') return null;
  try {
    const pxPerMm = 3.7795275591;
    const scale = 2.2;
    const cssWidth = Math.max(120, Math.round(params.widthMm * pxPerMm));
    const fontSizePx = params.fontSizePt * (96 / 72);
    const lineHeightPx = Math.round(fontSizePx * (params.lineHeightMultiplier ?? 1.42));
    const fontFamily =
      "'Inter', 'Noto Sans Tamil', 'Noto Sans Devanagari', 'Nirmala UI', system-ui, sans-serif";
    const fontSpec = `${params.bold ? '700' : '400'} ${fontSizePx.toFixed(1)}px ${fontFamily}`;

    const measureCanvas = document.createElement('canvas');
    const mCtx = measureCanvas.getContext('2d');
    if (!mCtx) return null;
    mCtx.font = fontSpec;

    const lines: string[] = [];
    const paragraphs = params.text.split(/\r?\n/);

    for (const para of paragraphs) {
      if (!para.trim()) {
        lines.push('');
        continue;
      }
      const words = para.split(/(\s+)/);
      let current = '';
      for (const token of words) {
        const candidate = current + token;
        if (mCtx.measureText(candidate).width <= cssWidth - 2) {
          current = candidate;
        } else {
          if (current.trim()) {
            lines.push(current.trimEnd());
            current = token.trimStart();
          } else {
            // Very long unbroken token (e.g. URL)
            let chunk = '';
            for (const ch of token) {
              if (mCtx.measureText(chunk + ch).width > cssWidth - 2 && chunk) {
                lines.push(chunk);
                chunk = ch;
              } else {
                chunk += ch;
              }
            }
            current = chunk;
          }
        }
      }
      if (current.trim()) lines.push(current.trimEnd());
    }

    if (lines.length === 0) lines.push('');
    const cssHeight = Math.max(lineHeightPx, lines.length * lineHeightPx + 4);

    const canvas = document.createElement('canvas');
    canvas.width = Math.round(cssWidth * scale);
    canvas.height = Math.round(cssHeight * scale);
    const ctx = canvas.getContext('2d');
    if (!ctx) return null;

    ctx.scale(scale, scale);
    ctx.font = fontSpec;
    ctx.fillStyle = params.colorHex;
    ctx.textBaseline = 'top';

    lines.forEach((line, idx) => {
      ctx.fillText(line, 0, idx * lineHeightPx + 1);
    });

    return {
      dataUrl: canvas.toDataURL('image/png'),
      heightMm: cssHeight / pxPerMm,
    };
  } catch {
    return null;
  }
}

function rgbToHex(c: RgbTuple): string {
  const toHex = (n: number) => Math.max(0, Math.min(255, n)).toString(16).padStart(2, '0');
  return `#${toHex(c.r)}${toHex(c.g)}${toHex(c.b)}`;
}

class PdfCursor {
  doc: jsPDF;
  y: number;

  constructor(doc: jsPDF, startY: number) {
    this.doc = doc;
    this.y = startY;
  }

  ensureSpace(neededMm: number): void {
    if (this.y + neededMm > BOTTOM_LIMIT_Y) {
      this.doc.addPage();
      this.y = TOP_START_Y;
    }
  }

  measureTextBlock(
    text: string,
    maxWidthMm: number,
    fontSizePt: number,
    bold = false
  ): {
    useUnicodeCanvas: boolean;
    lines: string[];
    heightMm: number;
    unicodePng?: { dataUrl: string; heightMm: number };
  } {
    if (hasNonWinAnsi(text)) {
      const rendered = renderUnicodeBlockToPng({
        text,
        widthMm: maxWidthMm,
        fontSizePt,
        bold,
        colorHex: rgbToHex(COLORS.ink),
      });
      if (rendered) {
        return {
          useUnicodeCanvas: true,
          lines: [],
          heightMm: rendered.heightMm,
          unicodePng: rendered,
        };
      }
    }

    const safeText = normalizeWinAnsi(text);
    this.doc.setFont('helvetica', bold ? 'bold' : 'normal');
    this.doc.setFontSize(fontSizePt);
    const lines = this.doc.splitTextToSize(safeText, maxWidthMm) as string[];
    const lineH = fontSizePt * 0.45;
    return {
      useUnicodeCanvas: false,
      lines,
      heightMm: Math.max(lineH, lines.length * lineH),
    };
  }

  drawTextBlock(
    text: string,
    x: number,
    maxWidthMm: number,
    opts: {
      fontSizePt?: number;
      bold?: boolean;
      color?: RgbTuple;
      gapAfterMm?: number;
    } = {}
  ): void {
    const fontSizePt = opts.fontSizePt ?? 10;
    const bold = opts.bold ?? false;
    const color = opts.color ?? COLORS.ink;
    const gapAfter = opts.gapAfterMm ?? 2.5;

    if (hasNonWinAnsi(text)) {
      const rendered = renderUnicodeBlockToPng({
        text,
        widthMm: maxWidthMm,
        fontSizePt,
        bold,
        colorHex: rgbToHex(color),
      });
      if (rendered) {
        this.ensureSpace(rendered.heightMm + 1);
        this.doc.addImage(
          rendered.dataUrl,
          'PNG',
          x,
          this.y,
          maxWidthMm,
          rendered.heightMm,
          undefined,
          'FAST'
        );
        this.y += rendered.heightMm + gapAfter;
        return;
      }
    }

    const safeText = normalizeWinAnsi(text);
    this.doc.setFont('helvetica', bold ? 'bold' : 'normal');
    this.doc.setFontSize(fontSizePt);
    this.doc.setTextColor(color.r, color.g, color.b);

    const lines = this.doc.splitTextToSize(safeText, maxWidthMm) as string[];
    const lineH = fontSizePt * 0.45;
    for (const line of lines) {
      this.ensureSpace(lineH + 1);
      this.doc.text(line, x, this.y + fontSizePt * 0.32);
      this.y += lineH;
    }
    this.y += gapAfter;
  }

  drawSectionTitle(title: string): void {
    this.ensureSpace(12);
    this.doc.setFillColor(COLORS.sage.r, COLORS.sage.g, COLORS.sage.b);
    this.doc.rect(MARGIN_X, this.y + 0.8, 2.2, 4.6, 'F');
    this.doc.setFont('helvetica', 'bold');
    this.doc.setFontSize(11.5);
    this.doc.setTextColor(COLORS.walnut.r, COLORS.walnut.g, COLORS.walnut.b);
    this.doc.text(normalizeWinAnsi(title), MARGIN_X + 4.5, this.y + 4.5);
    this.y += 8.2;
  }
}

export function createAnalysisPdfBlob(
  record: AnalysisResult,
  options: PdfExportOptions
): GeneratedPdfResult {
  const { uiLang, t } = options;
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const filename = buildPdfFilename(record);

  // 1. Header Banner (LoanShield AI logo + app name + local badge)
  doc.setFillColor(COLORS.ivory.r, COLORS.ivory.g, COLORS.ivory.b);
  doc.rect(0, 0, PAGE_W, 27, 'F');
  doc.setDrawColor(COLORS.walnut.r, COLORS.walnut.g, COLORS.walnut.b);
  doc.setLineWidth(0.5);
  doc.line(MARGIN_X, 27, PAGE_W - MARGIN_X, 27);

  const logoDataUrl = createShieldLogoDataUrl();
  if (logoDataUrl) {
    doc.addImage(logoDataUrl, 'PNG', MARGIN_X, 6.5, 13.5, 13.5, undefined, 'FAST');
  } else {
    doc.setFillColor(COLORS.walnut.r, COLORS.walnut.g, COLORS.walnut.b);
    doc.roundedRect(MARGIN_X, 6.5, 13.5, 13.5, 2.5, 2.5, 'F');
  }

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(14.5);
  doc.setTextColor(COLORS.walnut.r, COLORS.walnut.g, COLORS.walnut.b);
  doc.text('LoanShield AI', MARGIN_X + 17, 12.2);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.8);
  doc.setTextColor(COLORS.muted.r, COLORS.muted.g, COLORS.muted.b);
  doc.text('Detect Before You Trust', MARGIN_X + 17, 17.5);

  // Right header badge: ON-DEVICE ANALYSIS
  doc.setFillColor(COLORS.sageTint.r, COLORS.sageTint.g, COLORS.sageTint.b);
  doc.roundedRect(PAGE_W - MARGIN_X - 44, 9, 44, 7.5, 2.5, 2.5, 'F');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(7.8);
  doc.setTextColor(COLORS.sageDarkText.r, COLORS.sageDarkText.g, COLORS.sageDarkText.b);
  doc.text('ON-DEVICE REPORT', PAGE_W - MARGIN_X - 22, 13.9, { align: 'center' });

  const cursor = new PdfCursor(doc, 34);

  // 2. Report Title & 3. Analysis Date/Time + Metadata
  cursor.drawTextBlock('Loan Safety Analysis Report', MARGIN_X, CONTENT_W, {
    fontSizePt: 18,
    bold: true,
    color: COLORS.walnut,
    gapAfterMm: 1.5,
  });

  const analyzedDisplay = record.analyzed_at
    ? formatDateTime(record.analyzed_at, 'en')
    : record.saved_at
      ? formatDateTime(record.saved_at, 'en')
      : null;

  const metaParts: string[] = [];
  if (analyzedDisplay && analyzedDisplay !== 'â€”') {
    metaParts.push(`Analysis Date: ${analyzedDisplay}`);
  }
  if (record.analysis_id) {
    metaParts.push(`Report ID: ${record.analysis_id}`);
  }
  if (record.model_version) {
    metaParts.push(`Model: ${record.model_version}`);
  }
  if (record.sms_sender) {
    metaParts.push(`Sender: ${record.sms_sender}`);
  }
  if (metaParts.length > 0) {
    cursor.drawTextBlock(metaParts.join('  |  '), MARGIN_X, CONTENT_W, {
      fontSizePt: 8.8,
      color: COLORS.muted,
      gapAfterMm: 5,
    });
  }

  // 4. Detected Category, 5. Risk Classification, 6. Risk Score, 7. Confidence, 9. Language Detected
  const riskPalette = getRiskPalette(record.risk_level);
  const categoryText = record.fraud_category || t.categories[record.fraud_category_key] || 'Unclassified';
  const localizedCat =
    uiLang !== 'en' && t.categories[record.fraud_category_key]
      ? `${categoryText} (${t.categories[record.fraud_category_key]})`
      : categoryText;

  const hasScore = typeof record.risk_score === 'number' && !Number.isNaN(record.risk_score);
  const hasConfidence =
    typeof record.confidence === 'number' && !Number.isNaN(record.confidence);
  const detectedLangText = record.detected_language?.label || record.detected_language?.code || '';

  // Compute summary card height cleanly
  const catPreview = cursor.measureTextBlock(localizedCat, CONTENT_W - 14, 14, true);
  const showMetaGrid = hasScore || hasConfidence || Boolean(detectedLangText);
  const cardHeight = 16 + catPreview.heightMm + 11 + (showMetaGrid ? 21 : 4);

  cursor.ensureSpace(cardHeight + 4);
  const cardTop = cursor.y;

  doc.setFillColor(COLORS.surface.r, COLORS.surface.g, COLORS.surface.b);
  doc.setDrawColor(COLORS.border.r, COLORS.border.g, COLORS.border.b);
  doc.setLineWidth(0.35);
  doc.roundedRect(MARGIN_X, cardTop, CONTENT_W, cardHeight, 3, 3, 'FD');

  // Left accent bar
  doc.setFillColor(riskPalette.accent.r, riskPalette.accent.g, riskPalette.accent.b);
  doc.roundedRect(MARGIN_X, cardTop, 2.5, cardHeight, 1.2, 1.2, 'F');

  let innerY = cardTop + 6;
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8);
  doc.setTextColor(COLORS.muted.r, COLORS.muted.g, COLORS.muted.b);
  doc.text('DETECTED CATEGORY', MARGIN_X + 7, innerY);

  innerY += 4.5;
  const savedCursorY = cursor.y;
  cursor.y = innerY;
  cursor.drawTextBlock(localizedCat, MARGIN_X + 7, CONTENT_W - 14, {
    fontSizePt: 14,
    bold: true,
    color: COLORS.walnut,
    gapAfterMm: 2,
  });
  innerY = cursor.y;
  cursor.y = savedCursorY;

  // Risk Classification pill
  doc.setFillColor(riskPalette.fill.r, riskPalette.fill.g, riskPalette.fill.b);
  doc.setDrawColor(riskPalette.accent.r, riskPalette.accent.g, riskPalette.accent.b);
  doc.setLineWidth(0.3);
  doc.roundedRect(MARGIN_X + 7, innerY, 36, 7, 2, 2, 'FD');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.8);
  doc.setTextColor(riskPalette.text.r, riskPalette.text.g, riskPalette.text.b);
  doc.text(riskPalette.label, MARGIN_X + 25, innerY + 4.8, { align: 'center' });

  innerY += 10.5;

  if (showMetaGrid) {
    doc.setDrawColor(COLORS.border.r, COLORS.border.g, COLORS.border.b);
    doc.setLineWidth(0.25);
    doc.line(MARGIN_X + 7, innerY - 2, PAGE_W - MARGIN_X - 7, innerY - 2);

    const colW = (CONTENT_W - 14) / 3;
    let colIdx = 0;

    if (hasScore) {
      const colX = MARGIN_X + 7 + colIdx * colW;
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(7.5);
      doc.setTextColor(COLORS.muted.r, COLORS.muted.g, COLORS.muted.b);
      doc.text('RISK SCORE', colX, innerY + 2.5);

      const barW = colW - 8;
      doc.setFillColor(COLORS.cream.r, COLORS.cream.g, COLORS.cream.b);
      doc.roundedRect(colX, innerY + 5, barW, 2.8, 1, 1, 'F');
      const clamped = Math.max(0, Math.min(100, record.risk_score));
      if (clamped > 0) {
        doc.setFillColor(riskPalette.accent.r, riskPalette.accent.g, riskPalette.accent.b);
        doc.roundedRect(colX, innerY + 5, (barW * clamped) / 100, 2.8, 1, 1, 'F');
      }
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(9.5);
      doc.setTextColor(COLORS.ink.r, COLORS.ink.g, COLORS.ink.b);
      doc.text(`${Math.round(record.risk_score)} / 100`, colX, innerY + 12.2);
      colIdx += 1;
    }

    if (hasConfidence) {
      const colX = MARGIN_X + 7 + colIdx * colW;
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(7.5);
      doc.setTextColor(COLORS.muted.r, COLORS.muted.g, COLORS.muted.b);
      doc.text('MODEL CONFIDENCE', colX, innerY + 2.5);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(10);
      doc.setTextColor(COLORS.ink.r, COLORS.ink.g, COLORS.ink.b);
      doc.text(`${Math.round(record.confidence! * 100)}%`, colX, innerY + 9);
      colIdx += 1;
    }

    if (detectedLangText) {
      const colX = MARGIN_X + 7 + colIdx * colW;
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(7.5);
      doc.setTextColor(COLORS.muted.r, COLORS.muted.g, COLORS.muted.b);
      doc.text('LANGUAGE DETECTED', colX, innerY + 2.5);
      const langSaveY = cursor.y;
      cursor.y = innerY + 4.5;
      cursor.drawTextBlock(detectedLangText, colX, colW - 4, {
        fontSizePt: 9.5,
        bold: true,
        color: COLORS.ink,
        gapAfterMm: 0,
      });
      cursor.y = langSaveY;
    }
  }

  cursor.y = cardTop + cardHeight + 5;

  // 10. Explanation & Detected Warning Indicators
  const explanationText =
    uiLang === 'ta'
      ? record.explanation_ta || record.explanation_en
      : uiLang === 'hi'
        ? record.explanation_hi || record.explanation_en
        : record.explanation_en;

  const hasIndicators =
    Array.isArray(record.detected_indicators) && record.detected_indicators.length > 0;

  if (explanationText || hasIndicators) {
    cursor.drawSectionTitle('Explanation & Warning Signs');

    if (explanationText) {
      cursor.drawTextBlock(explanationText, MARGIN_X + 2, CONTENT_W - 2, {
        fontSizePt: 10,
        color: COLORS.ink,
        gapAfterMm: 4,
      });
    }

    if (hasIndicators) {
      for (const ind of record.detected_indicators) {
        const indLabel =
          uiLang === 'ta' ? ind.label_ta || ind.label : uiLang === 'hi' ? ind.label_hi || ind.label : ind.label;
        const indWhat =
          uiLang === 'ta' ? ind.what_ta || ind.what_en : uiLang === 'hi' ? ind.what_hi || ind.what_en : ind.what_en;
        const sevLabel =
          ind.severity === 'high' ? '[High]' : ind.severity === 'medium' ? '[Medium]' : '[Low]';
        const sevColor =
          ind.severity === 'high'
            ? COLORS.dangerText
            : ind.severity === 'medium'
              ? COLORS.amberText
              : COLORS.sageDarkText;

        cursor.drawTextBlock(`${sevLabel} ${indLabel}`, MARGIN_X + 4, CONTENT_W - 4, {
          fontSizePt: 9.5,
          bold: true,
          color: sevColor,
          gapAfterMm: indWhat ? 0.8 : 2.5,
        });
        if (indWhat) {
          cursor.drawTextBlock(indWhat, MARGIN_X + 7, CONTENT_W - 7, {
            fontSizePt: 9,
            color: COLORS.muted,
            gapAfterMm: 2.8,
          });
        }
      }
      cursor.y += 2;
    }
  }

  // Privacy check for original message & retained phrases
  const canShowMessage = Boolean(
    record.message && record.message.trim().length > 0 && record.message_retained !== false
  );

  // 8. Detected Suspicious Phrases (only if present and permitted by retention state)
  const phrases =
    record.message_retained !== false && Array.isArray(record.highlighted_phrases)
      ? record.highlighted_phrases.filter((p) => Boolean(p && p.trim()))
      : [];

  if (phrases.length > 0) {
    cursor.drawSectionTitle('Detected Suspicious Phrases');
    cursor.drawTextBlock(phrases.map((p) => `"${p}"`).join('  |  '), MARGIN_X + 2, CONTENT_W - 2, {
      fontSizePt: 9.5,
      bold: true,
      color: COLORS.amberText,
      gapAfterMm: 4.5,
    });
  }

  // Recommendations (10.)
  const actions =
    uiLang === 'ta'
      ? record.recommended_actions_ta?.length
        ? record.recommended_actions_ta
        : record.recommended_actions
      : uiLang === 'hi'
        ? record.recommended_actions_hi?.length
          ? record.recommended_actions_hi
          : record.recommended_actions
        : record.recommended_actions;

  if (Array.isArray(actions) && actions.length > 0) {
    cursor.drawSectionTitle('Recommended Safe Actions');
    for (const action of actions) {
      cursor.drawTextBlock(`- ${action}`, MARGIN_X + 3, CONTENT_W - 4, {
        fontSizePt: 9.5,
        color: COLORS.ink,
        gapAfterMm: 2,
      });
    }
    cursor.y += 2.5;
  }

  // 11. Link Inspection Details (if URLs are present in retained message â€” strictly local string inspection)
  if (canShowMessage && record.message) {
    const urls = extractUrlsFromText(record.message);
    const inspectedLinks: LinkInspectionResult[] = [];
    for (const url of urls) {
      const inspected = inspectUrl(url);
      if (inspected.result) inspectedLinks.push(inspected.result);
    }

    if (inspectedLinks.length > 0) {
      cursor.drawSectionTitle('Link Inspection Details');
      for (const linkRes of inspectedLinks) {
        const linkRisk = getRiskPalette(linkRes.risk_level);
        cursor.drawTextBlock(
          `URL: ${linkRes.input}  (${linkRisk.label} - ${linkRes.risk_score}/100)`,
          MARGIN_X + 3,
          CONTENT_W - 4,
          {
            fontSizePt: 9.5,
            bold: true,
            color: linkRisk.text,
            gapAfterMm: 1,
          }
        );
        cursor.drawTextBlock(
          `Protocol: ${linkRes.protocol.toUpperCase()}  |  Host: ${linkRes.host}  |  Main Domain: ${linkRes.effective_domain}`,
          MARGIN_X + 5,
          CONTENT_W - 6,
          {
            fontSizePt: 8.8,
            color: COLORS.muted,
            gapAfterMm: 1.5,
          }
        );
        if (linkRes.warnings.length > 0) {
          for (const w of linkRes.warnings) {
            const wLabel =
              uiLang === 'ta' ? w.label_ta || w.label : uiLang === 'hi' ? w.label_hi || w.label : w.label;
            cursor.drawTextBlock(`- Warning: ${wLabel}`, MARGIN_X + 6, CONTENT_W - 7, {
              fontSizePt: 8.8,
              color: COLORS.ink,
              gapAfterMm: 1.2,
            });
          }
        } else {
          cursor.drawTextBlock(
            '- No obvious structural URL warning patterns found. Still verify the official website before visiting.',
            MARGIN_X + 6,
            CONTENT_W - 7,
            {
              fontSizePt: 8.8,
              color: COLORS.muted,
              gapAfterMm: 1.5,
            }
          );
        }
        cursor.drawTextBlock(
          'Inspected locally in your browser. This URL was never opened.',
          MARGIN_X + 5,
          CONTENT_W - 6,
          {
            fontSizePt: 8.2,
            color: COLORS.sageDarkText,
            gapAfterMm: 3,
          }
        );
      }
    }
  }

  // Original Message section â€” STRICTLY gated by opt-in privacy setting
  cursor.drawSectionTitle('Analyzed Message Record');
  if (canShowMessage && record.message) {
    cursor.drawTextBlock(record.message, MARGIN_X + 3, CONTENT_W - 4, {
      fontSizePt: 9.2,
      color: COLORS.ink,
      gapAfterMm: 4.5,
    });
  } else {
    cursor.drawTextBlock(
      'Original message text was hidden when saving to protect your privacy.',
      MARGIN_X + 3,
      CONTENT_W - 4,
      {
        fontSizePt: 9,
        color: COLORS.muted,
        gapAfterMm: 4.5,
      }
    );
  }

  // 12. Privacy Notice Box
  const privacyNotice =
    'Privacy Notice: This loan message analysis and PDF report were generated 100% locally on your device. No message text or personal report data is sent to any external AI or PDF generation server.';
  const noteMeasure = cursor.measureTextBlock(privacyNotice, CONTENT_W - 10, 8.6, false);
  const transparencyText = record.transparency_note ? `Note: ${record.transparency_note}` : '';
  const transMeasure = transparencyText
    ? cursor.measureTextBlock(transparencyText, CONTENT_W - 10, 8.2, false)
    : null;
  const boxHeight = 10 + noteMeasure.heightMm + (transMeasure ? transMeasure.heightMm + 3 : 0);

  cursor.ensureSpace(boxHeight + 4);
  const boxY = cursor.y + 1;
  doc.setFillColor(COLORS.creamSoft.r, COLORS.creamSoft.g, COLORS.creamSoft.b);
  doc.setDrawColor(COLORS.sage.r, COLORS.sage.g, COLORS.sage.b);
  doc.setLineWidth(0.35);
  doc.roundedRect(MARGIN_X, boxY, CONTENT_W, boxHeight, 2.5, 2.5, 'FD');

  cursor.y = boxY + 4;
  cursor.drawTextBlock(privacyNotice, MARGIN_X + 5, CONTENT_W - 10, {
    fontSizePt: 8.6,
    color: COLORS.sageDarkText,
    gapAfterMm: transMeasure ? 2 : 1,
  });
  if (transparencyText) {
    cursor.drawTextBlock(transparencyText, MARGIN_X + 5, CONTENT_W - 10, {
      fontSizePt: 8.2,
      color: COLORS.muted,
      gapAfterMm: 1,
    });
  }

  // Footer on every page
  const totalPages = doc.getNumberOfPages();
  for (let p = 1; p <= totalPages; p += 1) {
    doc.setPage(p);
    doc.setDrawColor(COLORS.border.r, COLORS.border.g, COLORS.border.b);
    doc.setLineWidth(0.25);
    doc.line(MARGIN_X, PAGE_H - 13, PAGE_W - MARGIN_X, PAGE_H - 13);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8);
    doc.setTextColor(COLORS.muted.r, COLORS.muted.g, COLORS.muted.b);
    doc.text(
      `LoanShield AI - On-Device Safety Report${record.analysis_id ? ` (${record.analysis_id})` : ''}`,
      MARGIN_X,
      PAGE_H - 8
    );
    doc.text(`Page ${p} of ${totalPages}`, PAGE_W - MARGIN_X, PAGE_H - 8, { align: 'right' });
  }

  const blob = doc.output('blob');
  return { blob, filename };
}

export async function downloadAnalysisPdf(
  record: AnalysisResult,
  options: PdfExportOptions
): Promise<string> {
  const { blob, filename } = createAnalysisPdfBlob(record, options);

  if (Capacitor.getPlatform() === 'android') {
    await savePdfOnAndroid(blob, filename);
    return filename;
  }

  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.rel = 'noopener';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);

  return filename;
}
