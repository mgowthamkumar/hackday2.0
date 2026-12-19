import { Capacitor, registerPlugin } from '@capacitor/core';

interface LoanShieldPdfPlugin {
  savePdf(options: {
    filename: string;
    data: string;
  }): Promise<{
    filename: string;
    location: string;
    uri?: string;
    publicDownload: boolean;
  }>;
}

const LoanShieldPdf = registerPlugin<LoanShieldPdfPlugin>('LoanShieldPdf');

export async function savePdfOnAndroid(
  blob: Blob,
  filename: string
) {
  if (Capacitor.getPlatform() !== 'android') {
    throw new Error('Native PDF saving is available only on Android.');
  }

  if (blob.type !== 'application/pdf') {
    throw new Error('Invalid PDF file.');
  }

  const data = await new Promise<string>((resolve, reject) => {
    const reader = new FileReader();

    reader.onload = () => {
      const result = reader.result;

      if (typeof result !== 'string') {
        reject(new Error('Unable to read PDF data.'));
        return;
      }

      const separator = result.indexOf(',');

      if (separator === -1) {
        reject(new Error('Invalid PDF data format.'));
        return;
      }

      resolve(result.substring(separator + 1));
    };

    reader.onerror = () => {
      reject(reader.error ?? new Error('Unable to read PDF.'));
    };

    reader.readAsDataURL(blob);
  });

  return LoanShieldPdf.savePdf({ filename, data });
}
