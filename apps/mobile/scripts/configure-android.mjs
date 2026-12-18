import fs from 'node:fs';
import path from 'node:path';

const projectRoot = process.cwd();
const manifestPath = path.join(projectRoot, 'android', 'app', 'src', 'main', 'AndroidManifest.xml');
const mainActivityPath = path.join(
  projectRoot,
  'android',
  'app',
  'src',
  'main',
  'java',
  'ph',
  'gov',
  'pca',
  'r10',
  'routingslip',
  'MainActivity.java'
);

if (!fs.existsSync(manifestPath)) {
  throw new Error(`AndroidManifest.xml not found at ${manifestPath}. Run "npx cap add android" first.`);
}

let manifest = fs.readFileSync(manifestPath, 'utf8');

if (!manifest.includes('android:usesCleartextTraffic=')) {
  manifest = manifest.replace(
    /<application\b/,
    '<application android:usesCleartextTraffic="false"'
  );
} else {
  manifest = manifest.replace(
    /android:usesCleartextTraffic="(?:true|false)"/,
    'android:usesCleartextTraffic="false"'
  );
}

const qrDeepLinkFilter = `
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <category android:name="android.intent.category.BROWSABLE" />
                <data android:scheme="https" android:host="pcar10-routing-slip.vercel.app" />
            </intent-filter>`;

if (!manifest.includes('android:host="pcar10-routing-slip.vercel.app"')) {
  const activityCloseIdx = manifest.indexOf('</activity>');
  if (activityCloseIdx === -1) {
    throw new Error('Could not find closing </activity> tag in AndroidManifest.xml');
  }
  manifest =
    manifest.slice(0, activityCloseIdx) +
    qrDeepLinkFilter +
    '\n        ' +
    manifest.slice(activityCloseIdx);
}

fs.writeFileSync(manifestPath, manifest, 'utf8');
console.log('Updated AndroidManifest.xml successfully.');

const mainActivityJava = `package ph.gov.pca.r10.routingslip;

import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.MediaStore;
import android.util.Base64;
import android.webkit.JavascriptInterface;
import android.webkit.URLUtil;
import android.webkit.WebView;
import android.widget.Toast;

import com.getcapacitor.BridgeActivity;

import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;

public class MainActivity extends BridgeActivity {
    private boolean downloadListenerAttached = false;
    private String pendingDeepLinkUrl = null;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        captureDeepLink(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        captureDeepLink(intent);
        loadPendingDeepLink();
    }

    @Override
    public void onStart() {
        super.onStart();
        attachWebViewHelpers();
        loadPendingDeepLink();
    }

    private void captureDeepLink(Intent intent) {
        if (intent == null) {
            return;
        }
        String action = intent.getAction();
        Uri data = intent.getData();
        if (Intent.ACTION_VIEW.equals(action) && data != null && "https".equalsIgnoreCase(data.getScheme())) {
            String host = data.getHost();
            if ("pcar10-routing-slip.vercel.app".equalsIgnoreCase(host)) {
                pendingDeepLinkUrl = data.toString();
            }
        }
    }

    private void loadPendingDeepLink() {
        if (pendingDeepLinkUrl == null || getBridge() == null) {
            return;
        }
        WebView webView = getBridge().getWebView();
        if (webView != null) {
            final String targetUrl = pendingDeepLinkUrl;
            pendingDeepLinkUrl = null;
            webView.post(() -> webView.loadUrl(targetUrl));
        }
    }

    private void attachWebViewHelpers() {
        if (downloadListenerAttached || getBridge() == null) {
            return;
        }
        WebView webView = getBridge().getWebView();
        if (webView == null) {
            return;
        }

        downloadListenerAttached = true;
        webView.addJavascriptInterface(new BlobDownloadBridge(), "AndroidBlobDownloader");
        webView.setDownloadListener((url, userAgent, contentDisposition, mimetype, contentLength) -> {
            if (url == null) {
                return;
            }
            String guessedName = URLUtil.guessFileName(url, contentDisposition, mimetype);
            if (guessedName == null || guessedName.isEmpty() || "downloadfile.bin".equals(guessedName)) {
                if (mimetype != null && mimetype.contains("pdf")) {
                    guessedName = "PCA-R10-Routing-Slip.pdf";
                } else if (mimetype != null && (mimetype.contains("spreadsheet") || mimetype.contains("excel"))) {
                    guessedName = "PCA-R10-Completed-Reports.xlsx";
                } else {
                    guessedName = "PCA-R10-Download";
                }
            }

            if (url.startsWith("blob:") || url.startsWith("data:")) {
                String safeUrl = JSONObject.quote(url);
                String safeName = JSONObject.quote(guessedName);
                String safeMime = JSONObject.quote(mimetype != null ? mimetype : "application/octet-stream");
                String js = "(async function(){"
                    + "try{"
                    + "const res=await fetch(" + safeUrl + ");"
                    + "const blob=await res.blob();"
                    + "const reader=new FileReader();"
                    + "reader.onloadend=function(){"
                    + "if(window.AndroidBlobDownloader){"
                    + "window.AndroidBlobDownloader.saveBase64File(reader.result||''," + safeName + ",blob.type||" + safeMime + ");"
                    + "}"
                    + "};"
                    + "reader.readAsDataURL(blob);"
                    + "}catch(e){console.error('Blob download failed',e);}"
                    + "})();";
                webView.post(() -> webView.evaluateJavascript(js, null));
            } else {
                try {
                    Intent browserIntent = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
                    startActivity(browserIntent);
                } catch (Exception ignored) {
                }
            }
        });
    }

    private class BlobDownloadBridge {
        @JavascriptInterface
        public void saveBase64File(String dataUrl, String rawFilename, String mimeType) {
            if (dataUrl == null || dataUrl.isEmpty()) {
                return;
            }
            try {
                String cleanBase64 = dataUrl;
                int commaIdx = dataUrl.indexOf(',');
                if (commaIdx != -1) {
                    cleanBase64 = dataUrl.substring(commaIdx + 1);
                }
                byte[] fileBytes = Base64.decode(cleanBase64, Base64.DEFAULT);
                String filename = (rawFilename == null || rawFilename.trim().isEmpty())
                    ? "PCA-R10-File"
                    : rawFilename.replaceAll("[\\\\/:*?\\\"<>|]", "_");
                String resolvedMime = (mimeType == null || mimeType.trim().isEmpty())
                    ? "application/octet-stream"
                    : mimeType;

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    ContentValues values = new ContentValues();
                    values.put(MediaStore.Downloads.DISPLAY_NAME, filename);
                    values.put(MediaStore.Downloads.MIME_TYPE, resolvedMime);
                    values.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS);
                    ContentResolver resolver = getContentResolver();
                    Uri uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
                    if (uri != null) {
                        try (OutputStream out = resolver.openOutputStream(uri)) {
                            if (out != null) {
                                out.write(fileBytes);
                                out.flush();
                            }
                        }
                    }
                } else {
                    File downloadsDir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
                    if (!downloadsDir.exists()) {
                        downloadsDir.mkdirs();
                    }
                    File outFile = new File(downloadsDir, filename);
                    try (FileOutputStream fos = new FileOutputStream(outFile)) {
                        fos.write(fileBytes);
                        fos.flush();
                    }
                }

                runOnUiThread(() ->
                    Toast.makeText(MainActivity.this, "Saved to Downloads: " + filename, Toast.LENGTH_LONG).show()
                );
            } catch (Exception e) {
                runOnUiThread(() ->
                    Toast.makeText(MainActivity.this, "Failed to save file: " + e.getMessage(), Toast.LENGTH_LONG).show()
                );
            }
        }
    }
}
`;

fs.mkdirSync(path.dirname(mainActivityPath), { recursive: true });
fs.writeFileSync(mainActivityPath, mainActivityJava, 'utf8');
console.log('Wrote MainActivity.java successfully.');
