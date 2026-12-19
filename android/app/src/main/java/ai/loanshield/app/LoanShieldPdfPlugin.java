package ai.loanshield.app;

import android.content.ContentValues;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.MediaStore;
import android.util.Base64;

import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.util.Locale;

@CapacitorPlugin(name = "LoanShieldPdf")
public class LoanShieldPdfPlugin extends Plugin {

    private static final int MAX_PDF_BYTES = 20 * 1024 * 1024;

    @PluginMethod
    public void savePdf(PluginCall call) {
        String filename = call.getString("filename");
        String base64 = call.getString("data");

        if (filename == null || base64 == null || base64.isEmpty()) {
            call.reject("PDF filename or data is missing.");
            return;
        }

        filename = filename.replaceAll("[^A-Za-z0-9._-]", "_");
        if (!filename.toLowerCase(Locale.ROOT).endsWith(".pdf")) {
            filename += ".pdf";
        }

        final byte[] pdfBytes;
        try {
            pdfBytes = Base64.decode(base64, Base64.DEFAULT);
        } catch (IllegalArgumentException exception) {
            call.reject("Invalid PDF data.");
            return;
        }

        if (pdfBytes.length == 0 || pdfBytes.length > MAX_PDF_BYTES) {
            call.reject("PDF is empty or exceeds the 20 MB limit.");
            return;
        }

        try {
            JSObject result = new JSObject();

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                ContentValues values = new ContentValues();
                values.put(MediaStore.MediaColumns.DISPLAY_NAME, filename);
                values.put(MediaStore.MediaColumns.MIME_TYPE, "application/pdf");
                values.put(
                    MediaStore.MediaColumns.RELATIVE_PATH,
                    Environment.DIRECTORY_DOWNLOADS + "/LoanShield"
                );
                values.put(MediaStore.MediaColumns.IS_PENDING, 1);

                Uri uri = getContext().getContentResolver().insert(
                    MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                    values
                );

                if (uri == null) {
                    throw new IllegalStateException("Could not create the Downloads entry.");
                }

                try {
                    OutputStream output = getContext().getContentResolver()
                        .openOutputStream(uri, "w");

                    if (output == null) {
                        throw new IllegalStateException("Could not open the PDF output.");
                    }

                    try (OutputStream stream = output) {
                        stream.write(pdfBytes);
                        stream.flush();
                    }

                    ContentValues completed = new ContentValues();
                    completed.put(MediaStore.MediaColumns.IS_PENDING, 0);

                    int updated = getContext().getContentResolver()
                        .update(uri, completed, null, null);

                    if (updated <= 0) {
                        throw new IllegalStateException("Could not finalize the PDF.");
                    }
                } catch (Exception exception) {
                    getContext().getContentResolver().delete(uri, null, null);
                    throw exception;
                }

                result.put("filename", filename);
                result.put("location", "Downloads/LoanShield");
                result.put("uri", uri.toString());
                result.put("publicDownload", true);
            } else {
                File directory = getContext().getExternalFilesDir(
                    Environment.DIRECTORY_DOWNLOADS
                );

                if (directory == null || (!directory.exists() && !directory.mkdirs())) {
                    throw new IllegalStateException("Could not access app storage.");
                }

                File outputFile = new File(directory, filename);

                try (FileOutputStream output = new FileOutputStream(outputFile)) {
                    output.write(pdfBytes);
                    output.flush();
                }

                result.put("filename", filename);
                result.put("location", outputFile.getAbsolutePath());
                result.put("publicDownload", false);
            }

            call.resolve(result);
        } catch (Exception exception) {
            call.reject("Unable to save the PDF report.", exception);
        }
    }
}
