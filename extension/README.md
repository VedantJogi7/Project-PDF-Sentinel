# PDF Sentinel - Chrome Browser Extension (Manifest V3)

> **AI-Powered Real-Time PDF Threat Inspector**  
> An enterprise-grade, cyberpunk glassmorphic browser extension that automatically detects PDF documents opened in Google Chrome, conducts instant AI structural analysis, and delivers deep MITRE ATT&CK telemetry and a 31-feature structural breakdown right inside the browser.

---

## 🌟 Key Features

1. **Automatic In-Browser PDF Detection**:
   - Automatically monitors active browser tabs for PDF documents (via URL patterns, PDF MIME types, and embedded viewers).
   - Injects a floating cybernetic **Sentinel HUD badge** directly onto the PDF page for 1-click scanning and threat verdicts without leaving the document.
   - Updates the extension icon badge dynamically (`PDF` in cyan, `SAFE` in emerald, `MAL` in neon crimson).
2. **Manual Upload Dropzone**:
   - Built-in drag-and-drop file scanner directly in the extension popup for local documents.
3. **Comprehensive Cyber Threat Results**:
   - **File Telemetry**: Filename, size in KB, SHA-256 with 1-click copy, and inference latency.
   - **Verdict Banner**: Glowing Emerald (`BENIGN / SAFE`) or Pulsing Crimson (`MALICIOUS THREAT`).
   - **Animated Circular SVG Confidence Gauge**: Precision percentage display.
   - **"Why This Is Unsafe" Diagnostics**: Maps triggered structural hooks (`/Launch`, `/OpenAction`, `/JS`, `/JBIG2Decode`) to severity ratings, threat details, and MITRE ATT&CK harm descriptions.
   - **Full 31-Feature Structural Contract Table**: Expandable inspection drawer covering all CIC-Evasive-PDFMal2022 feature vectors, with triggered high-risk indicators flagged.
   - **Instant Cryptographic Cache**: Detects and indicates `<1ms` SHA-256 cache hits.
4. **Operator Authentication & History**:
   - Sign in and register directly within the extension.
   - Real-time search and filter across previous scan telemetry records.
   - 1-click to reload any past scan verdict into the detailed inspector view.
5. **CDR — Content Disarm & Reconstruct (PDF Sanitization & Cleaning)**:
   - Strip all malicious structures, triggers, and payload streams (`/JS`, `/AA`, `/OpenAction`, `/Launch`, `/EmbeddedFiles`, `/RichMedia`, `/XFA`, `/ObjStm`, `/Encrypt`, `/URI`) while preserving visual layouts, fonts, and clean text.
   - Available in 3 convenient access points:
     - **Post-Scan CDR Card**: Appears directly in the scan result card with threat family tags and a 1-click **"Sanitize & Download Clean PDF"** button.
     - **Dedicated "CDR Clean" Tab**: Instant direct disarm dropzone and 1-click active tab sanitizer without requiring prior ML analysis.
     - **In-Page Floating HUD**: 1-click in-page **"Sanitize & Disarm PDF (CDR)"** button that automatically downloads the clean document and reveals an inline audit log.
   - **Interactive CDR Audit Log**: Real-time breakdown of neutralized structural objects, nullified dictionary keys, scrubbed streams, and clean file size.
6. **Configurable Host / Domain**:
   - Seamlessly switch between local host (`http://127.0.0.1:5000`) and custom remote server domains.
   - Built-in "Test Ping" tool for connection and latency verification.
7. **Web Portal Integration**:
   - Direct button to launch the full PDF Sentinel web dashboard in a new tab.

---

## 🚀 How to Install in Google Chrome

1. **Open Chrome Extension Settings**:
   - In Google Chrome, navigate to `chrome://extensions/` (or click Menu $\rightarrow$ Extensions $\rightarrow$ Manage Extensions).
2. **Enable Developer Mode**:
   - In the top-right corner of the Extensions page, toggle **Developer mode** to **ON**.
3. **Load Unpacked Extension**:
   - Click the **"Load unpacked"** button in the top-left corner.
   - Select the extension folder:
     ```
     D:\ML Projects\PDF MALWARE DETECTION\WEB\extension
     ```
4. **Pin PDF Sentinel**:
   - Click the puzzle icon (Extensions) on Chrome's toolbar and pin **PDF Sentinel - AI Threat Inspector**.

---

## 🧪 Testing the Extension

1. **Ensure the Backend is Running**:
   ```bash
   cd "D:\ML Projects\PDF MALWARE DETECTION\WEB"
   python app.py
   ```
2. **Manual File Scan**:
   - Click the **PDF Sentinel** icon in your Chrome toolbar.
   - Drag and drop any `.pdf` file into the dropzone (or click "Browse PDF File").
   - Watch the animated radar scanner analyze the file and render the circular confidence gauge, verdict, and full 31-feature table.
3. **Automatic Page Detection**:
   - Open any PDF in Chrome (e.g. any online PDF URL such as `https://www.w3.org/WAI/ER/tests/xhtml/testfiles/resources/pdf/dummy.pdf` or a local PDF file).
   - Notice the floating **PDF Sentinel** HUD badge in the top-right corner of the page.
   - Click **"Analyze Threat Level"** or open the extension popup and click **"Scan Active Tab PDF"**.
4. **Operator Sign In**:
   - Click the **Agent** tab in the extension popup.
   - Sign in with demo credentials:
     - **Username**: `admin`
     - **Password**: `password123`
   - Scans will automatically be saved and displayed under the **History** tab.
5. **Configuration**:
   - Go to the **Config** tab to test your server ping or update the backend URL.
