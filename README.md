# 🛡️ PDF Sentinel: An Explainable, Evidence-Fused System for Detecting Malicious PDFs and Rebuilding Safe Copies

[![Python](https://img.shields.io/badge/Python-3.11-blue.svg)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Backend-Flask%203.0.3-green.svg)](https://flask.palletsprojects.com/)
[![Chrome Extension](https://img.shields.io/badge/Extension-Manifest%20V3-orange.svg)](https://developer.chrome.com/docs/extensions/mv3/)
[![Ensemble ML](https://img.shields.io/badge/Ensemble-RF%20%2B%20XGBoost%20%2B%20LightGBM-purple.svg)]()
[![Test Accuracy](https://img.shields.io/badge/Test%20Accuracy-99.47%25-brightgreen.svg)]()
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1204.002-red.svg)](https://attack.mitre.org/techniques/T1204/002/)

**PDF Sentinel** is a full-stack static cybersecurity framework engineered to inspect Portable Document Format (PDF) documents without ever executing them, explain security verdicts in clear, human-readable language, and reconstruct disarmed, safe copies on demand. 

In enterprise and academic environments alike, the PDF format has become the universal medium for exchanging invoices, contracts, academic manuscripts, and administrative forms. Because users routinely open PDFs received via email and messaging platforms with implicit trust, attackers frequently weaponize the internal richness of the PDF specification—embedding obfuscated JavaScript, automatic execution triggers, external launch actions, hidden object streams, and malicious file attachments. Traditional defenses struggle to balance speed, accuracy, and transparency: signature-based antivirus scanners fail against newly mutated or obfuscated payloads, while dynamic sandboxes incur heavy computational overhead and are vulnerable to environment-aware evasion techniques. Furthermore, most academic machine learning prototypes end at an offline accuracy table, offering no guidance on how a statistical model behaves when deployed inside a live user-facing tool, how corrupted inputs are handled, or how non-technical users can trust an opaque probability score.

**PDF Sentinel** closes this gap between machine learning research and deployable endpoint security. Rather than allowing a black-box classifier to convict files unilaterally, PDF Sentinel pairs a **validation-tuned soft-voting ensemble** (`Random Forest : XGBoost : LightGBM = 1 : 1 : 2`) with a deterministic, **rule-based Evidence-Fusion Engine** governed by the strict architectural invariant `ML_ONLY_CANNOT_CONVICT`. Delivered simultaneously as a **Flask web portal** (featuring SHA-256 result caching, worker-thread concurrency, and an interactive attack simulator) and a **Manifest V3 Chrome Extension**, the platform also integrates a **Content Disarm and Reconstruction (CDR)** module that strips active threats and rebuilds clean documents with a complete cryptographic audit trail.

---

## 👥 Authors & Academic Affiliation

* **Authors:** Vedant Jogi, Sairaj Patil, Onkar Kakde, and Sanket Mathpati
* **Faculty Mentors:** Prof. Kusumlata Pawar & Prof. Supriya Sawarkar
* **Institution:** Department of Information Technology, JSPM’s Rajarshi Shahu College of Engineering (RSCOE), Tathawade, Pune – 411033, India

---

## 🎯 Core Contributions & Architectural Philosophy

PDF Sentinel is built around five foundational engineering principles designed to ensure safety, reproducibility, and operational trust in real-world deployments:

1. **Zero-Execution Static Analysis & Hex-Escape Canonicalization:** The analysis engine never opens, renders, or executes PDF content in a viewer or JavaScript runtime. Instead, it combines `PyMuPDF` (`fitz`) object-tree traversal with a dedicated raw-byte inspection pass. Because the ISO 32000 PDF specification permits any character inside a PDF name object to be written as a hexadecimal escape sequence (for example, disguising `/Launch` as `/#4caunch`), PDF Sentinel canonicalizes all hexadecimal escapes prior to feature extraction so obfuscated and plain keywords yield identical structural vectors.
2. **Bounded Stream Inflation & Recursive JavaScript Recovery:** Compressed object streams are decoded strictly along their declared filter chains (`FlateDecode`, `ASCII85Decode`, and `ASCIIHexDecode`) under explicit per-stream and total-volume memory caps to neutralize decompression bombs. Extracted script blocks undergo iterative static de-obfuscation—unrolling `String.fromCharCode` sequences, Base64 payloads, URL percent-encoding, and hexadecimal escapes until convergence or a maximum recursion depth is reached.
3. **Leakage-Controlled 31-Feature Contract:** All models were trained on deduplicated, conflict-free records from the **CIC-Evasive-PDFMal2022** benchmark corpus using strict pipeline isolation (`7,016` training / `1,504` validation / `1,504` held-out test samples). The production scanner dynamically reads its expected 31 feature column names, ensemble weights, and decision threshold from exported model metadata rather than hard-coding values, guaranteeing zero training-serving skew.
4. **Governance-Driven Evidence Fusion (`ML_ONLY_CANNOT_CONVICT`):** Statistical probability alone is barred from declaring a document malicious. Instead, the Evidence-Fusion Engine synthesizes ensemble probability with verified executable object dictionaries, decoded JavaScript indicators, YARA signature rules, and byte-block entropy across **Strong**, **Moderate**, and **Informational** severity tiers—mapping high-risk behaviors directly to **MITRE ATT&CK Technique T1204.002** (*User Execution: Malicious File*).
5. **Honest Refusal Over Guessing & Audit-Logged CDR:** When confronted with severely malformed headers, unsupported encryption, or truncated stream filters that cause parser failure, PDF Sentinel explicitly returns an **Unscannable** verdict rather than risking a false sense of security through heuristic guessing. For flagged documents, the integrated CDR engine strips active triggers across catalogs, pages, and annotations, runs deep garbage collection, and delivers a sanitized PDF alongside its new SHA-256 fingerprint and audit log.

---

## 🏗️ End-to-End System Architecture & Request Lifecycle

Every document submitted through either the web dashboard or the browser extension follows a deterministic, multi-stage inspection pipeline designed for both low latency on small files and non-blocking throughput on large uploads:

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                       CLIENT LAYER (WEB & BROWSER)                      │
│  ┌─────────────────────────────────┐  ┌──────────────────────────────┐  │
│  │ Flask Web Portal (templates/)   │  │ Chrome Extension (Manifest V3)│  │
│  │ • Drag-and-Drop Scanner         │  │ • Auto-Scan on PDF Tab Open  │  │
│  │ • 4-Scenario Attack Simulator   │  │ • Floating In-Page Verdict UI│  │
│  │ • Searchable User Scan History  │  │ • Popup (Scan, CDR, History) │  │
│  └────────────────┬────────────────┘  └──────────────┬───────────────┘  │
└───────────────────┼──────────────────────────────────┼──────────────────┘
                    │        HTTPS REST API            │
                    └────────────────┬─────────────────┘
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                    FLASK APPLICATION & CONCURRENCY                      │
│  1. Filename Sanitizer & SHA-256 Fingerprint Computation                │
│  2. SQLite Scan Cache Lookup (Hit → Instant Return | Miss → Analyze)    │
│  3. Routing: ≤ 500 KB (Synchronous) | > 500 KB up to 50 MB (4 Workers)  │
└────────────────────────────────────┬────────────────────────────────────┘
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                 STATIC ANALYSIS ENGINE (ZERO EXECUTION)                 │
│  • PyMuPDF (fitz) Object Tree Traversal + Raw Byte Pass                 │
│  • Hex-Escape Name Canonicalization (e.g., /#4caunch → /Launch)         │
│  • Bounded Stream Inflation (Flate, ASCII85, ASCIIHex)                  │
│  • Recursive JS Recovery (charCode, Base64, URL/Hex Unrolling)          │
│  • YARA Rule Matching (High & Medium Severity) + Byte-Block Entropy     │
└────────────────────────────────────┬────────────────────────────────────┘
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│             31-FEATURE CONTRACT & SOFT-VOTING ENSEMBLE                  │
│  • 12 File Structure + 13 Exploit Indicators + 6 Content Signals        │
│  • Weighted Soft Voting: Random Forest (1) + XGBoost (1) + LightGBM (2) │
│  • Security-Tuned Decision Threshold: 0.50 (Inference: ~0.23 ms/sample) │
└────────────────────────────────────┬────────────────────────────────────┘
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│           EVIDENCE-FUSION ENGINE (ML_ONLY_CANNOT_CONVICT)               │
│  • Strong Tier   → Verified Object / Decoded JS / High YARA → MALICIOUS │
│  • Moderate Tier → Medium YARA (Needs Corroboration)        → SUSPICIOUS│
│  • Info Tier     → ML Probability / Entropy / Secondary     → SUPPORTS  │
│  • Parser Error  → Malformed / Bomb / Encrypted Failure     → UNSCANNABLE│
│  • Plain-English Threat Explanations + MITRE ATT&CK T1204.002 Mapping   │
└────────────────────────────────────┬────────────────────────────────────┘
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                OPTIONAL CDR SANITIZATION (models/cdr.py)                │
│  • Nulls Dangerous Keys & Strips Catalog/Page/Annotation Actions        │
│  • Garbage Collection & Stream Cleaning → Clean PDF + SHA-256 + Log     │
└─────────────────────────────────────────────────────────────────────────┘
```

### Step-by-Step Execution Flow
1. **Cryptographic Fingerprinting & Cache Deduplication:** Upon upload, the server sanitizes the filename and computes a **SHA-256 hash** of the raw file bytes. It immediately queries the SQLite persistence layer (`database/pdf_malware.db`). If an identical byte stream has already been inspected (and cache bypass is disabled), the stored verdict, confidence score, and threat explanations are returned instantaneously in a single database lookup.
2. **Adaptive Concurrency Routing:** Cache misses are routed dynamically based on payload size (`config.py`). Lightweight files up to **500 KB** are processed synchronously within the active HTTP request for immediate response, while larger documents up to the **50 MB** upload ceiling are dispatched to a **four-thread background worker pool**, allowing the client UI to poll smoothly without blocking web server workers.
3. **Static Parsing, De-obfuscation & YARA Inspection:** `models/pipeline.py` parses the internal cross-reference (`xref`) tables and object dictionaries using `PyMuPDF` while running a parallel raw-byte scanner to normalize hex-encoded PDF names, inflate compressed streams safely, recursively recover hidden JavaScript, match YARA rules, and calculate Shannon byte-block entropy.
4. **Ensemble Scoring & Evidence Fusion:** The extracted 31-feature vector is scored by the soft-voting ensemble (`0.23 ms` inference time). `models/explainer.py` then fuses the model probability with structural and YARA findings to issue one of four definitive verdicts—**Benign**, **Suspicious**, **Malicious**, or **Unscannable**—accompanied by plain-English threat descriptions.
5. **On-Demand CDR Reconstruction:** When requested by the user, `models/cdr.py` clones the uploaded document, strips all active scripts, automatic triggers, external URIs, and embedded payloads, saves the rebuilt PDF with maximum garbage collection, and provides the sanitized download alongside its new SHA-256 checksum.

---

## 📊 Dataset Engineering & The 31-Feature Contract

### Dataset Hygiene & Leakage Prevention
To ensure that reported performance reflects genuine generalization rather than data leakage, the training pipeline (`TRAINING CODE.html`) enforces strict preprocessing isolation on the **CIC-Evasive-PDFMal2022** dataset:
* **Cleaning & Conflict Resolution:** Starting from `10,026` raw rows and `33` columns, `1` unlabeled record was removed and rows exhibiting identical feature vectors with conflicting class labels were purged, leaving **10,024 verified documents** (`55.4%` malicious, `44.6%` benign). File identifier strings were dropped prior to feature extraction.
* **Stratified Three-Way Split:** The cleaned corpus was partitioned using stratified sampling into **7,016 training (70%)**, **1,504 validation (15%)**, and **1,504 held-out test (15%)** records with programmatic verification that zero row indices overlap across partitions. All missing-value imputers, feature scalers, and categorical encoders were fitted exclusively inside `scikit-learn` pipelines on the training split. Model selection, ensemble weighting, and threshold tuning were finalized solely on the validation set before a single final evaluation on the held-out test partition.

### The 31-Feature Contract (`models/pipeline.py`)
Both the offline training notebook and the live scanner enforce an identical 31-feature schema divided across three functional domains. At startup, the inference engine verifies that the serialized model metadata matches all 31 expected feature names and threshold parameters before accepting scan requests:

| Feature Category | Count | Extracted Structural & Semantic Features | Security Rationale |
| :--- | :---: | :--- | :--- |
| **File Structure** | **12** | `pdfsize`, `metadata size`, `pages`, `xref length`, `title characters`, `obj`, `endobj`, `stream`, `endstream`, `xref`, `trailer`, `startxref` | Detects malformed cross-reference tables, mismatched `obj`/`endobj` delimiters, anomalous metadata padding, and structural packing. |
| **Exploit Indicators** | **13** | `/OpenAction`, `/Launch`, `/JavaScript`, `/JS`, `/AA`, `/JBIG2Decode`, `/EmbeddedFile`, `/AcroForm`, `/RichMedia`, `/XFA`, `/ObjStm`, `/Encrypt`, `isEncrypted` | Captures automatic execution triggers, embedded script engines, heap-spray decoder filters (`JBIG2`), hidden object streams, and encrypted payload containers. |
| **Content Signals** | **6** | `embedded files`, `images`, `text (yes/no)`, `header (%PDF version)`, `pageno`, `Colors` | Distinguishes legitimate multi-page, text-and-image-rich documents from hollow single-page dropper shells carrying minimal visible content. |

---

## ⚖️ Evidence-Fusion Governance Matrix (`ML_ONLY_CANNOT_CONVICT`)

A central contribution of PDF Sentinel is decoupling statistical anomaly detection from final verdict authority. Naive detectors frequently trigger false positives when benign security reports or technical manuals contain words like `/JavaScript` in plain paragraph text, or when standard forms contain an empty `/AA` (Additional Actions) dictionary. PDF Sentinel eliminates these failure modes through deterministic corroboration rules inside `models/explainer.py`:

| Evidence Family | Governance Tier | Verdict Impact & Engineering Rule Enforcement |
| :--- | :---: | :--- |
| **Verified executable feature in parsed objects** | **Strong** | Issues **Malicious** only when the dangerous keyword exists inside an actual parsed PDF object dictionary and contains an executable action (empty `/AA` dictionaries are ignored). |
| **Decoded JavaScript findings** | **Strong** | Issues **Malicious** when recursive de-obfuscation uncovers suspicious script execution calls or encoded payload loaders. |
| **Suspicious PDF names in visible page text** | **Strong** | Issues **Malicious** when raw exploit markers appear injected within visible page text streams (catches malformed/evasive dropper simulations). |
| **YARA signature match (High severity)** | **Strong** | Issues **Malicious** upon matching high-confidence exploit or shellcode YARA patterns. |
| **YARA signature match (Medium severity)** | **Moderate** | Issues **Suspicious**, flagging the file for caution and optional CDR cleaning without over-convicting as confirmed malware. |
| **Secondary PDF structural features** | **Informational** | Surfaced in the feature breakdown table for analyst context; never triggers a verdict independently. |
| **Soft-Voting Ensemble Probability ($\ge 0.50$)** | **Informational** | Logged as supporting statistical evidence when above the `0.50` security threshold, but explicitly blocked from convicting alone via `ML_ONLY_CANNOT_CONVICT = True`. |
| **Byte-block Shannon entropy** | **Informational** | Measures stream randomness/packing for diagnostic telemetry; never raises a verdict on its own. |
| **Parser / Stream Decoder Failure** | **Refusal** | Issues **Unscannable** whenever `PyMuPDF` or stream filter inflation fails, prioritizing honest refusal over unsafe guessing. |

Every triggered finding is translated into a plain-English explanation detailing *why* the specific PDF construct is dangerous, and high-severity execution vectors are mapped directly to **MITRE ATT&CK Technique T1204.002** (*User Execution: Malicious File*).

---

## 📈 Experimental Benchmarks & Model Explainability

### 1. Validation Set Model Selection (1,504 Files)
Nine candidate algorithms were evaluated on the validation split. Tree-based models were configured with `500` estimators (`XGBoost` at max depth `6` with learning rate `0.04`; `LightGBM` with `31` leaves and learning rate `0.04`), using class weighting (`scale_pos_weight`) to account for class distribution. An integer probability search over validation predictions determined optimal soft-voting weights of **Random Forest : XGBoost : LightGBM : SVM = 1 : 1 : 2 : 0**, dropping SVM and assigning half the voting weight to LightGBM. Selecting the highest-recall operating point subject to a validation false-positive rate $\le 0.50\%$ yielded a decision threshold of **`0.50`**:

| Classifier / Ensemble | Accuracy | Precision | Recall | F1-Score | False-Positive Rate (FPR) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Soft-Voting Ensemble (1 : 1 : 2)** | **0.9973** | **0.9976** | **0.9976** | **0.9976** | **0.0030** |
| XGBoost | 0.9967 | 0.9964 | 0.9976 | 0.9970 | 0.0045 |
| Random Forest | 0.9967 | 0.9976 | 0.9964 | 0.9970 | 0.0030 |
| LightGBM | 0.9967 | 0.9976 | 0.9964 | 0.9970 | 0.0030 |
| Stacking Ensemble | 0.9967 | 0.9976 | 0.9964 | 0.9970 | 0.0030 |
| Decision Tree | 0.9900 | 0.9916 | 0.9904 | 0.9910 | 0.0104 |
| K-Nearest Neighbors (KNN) | 0.9727 | 0.9925 | 0.9580 | 0.9750 | 0.0090 |
| Support Vector Machine (SVM) | 0.9727 | 0.9962 | 0.9544 | 0.9749 | 0.0045 |
| Logistic Regression | 0.9362 | 0.9973 | 0.8873 | 0.9391 | 0.0030 |

### 2. Held-Out Test Partition Evaluation (1,504 Files: 671 Benign, 833 Malicious)
After refitting the chosen soft-voting ensemble on the combined `training + validation` partitions (`8,520` files), the model was evaluated once on the untouched `1,504`-file test set—achieving **1,496 / 1,504** correct predictions (`829` true positives, `667` true negatives, `4` false positives, and `4` false negatives):

| Performance Metric | Held-Out Test Score | Operational Interpretation |
| :--- | :---: | :--- |
| **Overall Classification Accuracy** | **99.47%** | High generalization across evasive and standard PDF samples |
| **Malicious Precision / Recall / F1** | **0.9952 / 0.9952 / 0.9952** | Catches 99.52% of malicious documents with minimal missed threats |
| **Benign Precision / Recall / F1** | **0.9940 / 0.9940 / 0.9940** | Preserves usability for clean documents |
| **ROC-AUC / PR-AUC** | **0.9997 / 0.9998** | Near-perfect probability ranking across operating thresholds |
| **False-Positive Rate (FPR)** | **0.60% (4 of 671)** | Closely tracks the 0.50% validation target within natural sampling variance |
| **False-Negative Rate (FNR)** | **0.48% (4 of 833)** | Strong resilience against obfuscated structural evasion |
| **Model Inference Time** | **~0.23 ms / sample** | Sub-millisecond vector scoring (excluding initial parsing/YARA I/O) |

### 3. Global SHAP Feature Importance (LightGBM)
To verify that the ensemble relies on meaningful security indicators rather than spurious dataset artifacts, TreeSHAP values were computed across the validation set. The top ten features ranked by mean absolute SHAP contribution (`mean |SHAP|`) align closely with domain threat intelligence:
1. **`metadata size`** (`2.48`) — Anomalous document info dictionaries frequently used to pad or conceal payload offsets.
2. **`JavaScript`** (`1.67`) — Presence of `/JavaScript` action entries.
3. **`JS (encoded)`** (`1.67`) — Presence of abbreviated `/JS` script dictionaries.
4. **`startxref`** (`0.75`) — Byte offset anomalies in the cross-reference table pointer.
5. **`obj`** (`0.70`) — Total indirect object count and structural density.
6. **`/OpenAction`** (`0.64`) — Automatic execution triggers fired immediately upon document open.
7. **`stream`** (`0.53`) & **`pdfsize`** (`0.53`) — Encoded data stream frequency and total file byte footprint.
8. **`xref`** (`0.40`) & **`images`** (`0.37`) — Cross-reference section structure and embedded visual object count.

---

## 🖥️ Web Portal & Manifest V3 Browser Extension

PDF Sentinel ships with two synchronized user interfaces backed by a shared REST API and SQLite database:

* **Flask Web Portal (`app.py`, `templates/`, `static/`):**
  * **Interactive Landing & Attack Simulator (`home.html`):** Displays live benchmark statistics and includes an interactive four-scenario attack simulator demonstrating how PDF Sentinel dissects weaponized payloads safely.
  * **Drag-and-Drop Scanner & CDR Workbench (`scan.html`, `scan.js`):** Supports instant synchronous scanning for files $\le 500\text{ KB}$, asynchronous worker-pool polling for large PDFs up to $50\text{ MB}$, full 31-feature inspection tables, plain-English threat cards, and one-click CDR sanitized PDF downloads.
  * **Authenticated Scan History (`history.html`, `login.html`, `signup.html`):** Uses hashed password storage and `HttpOnly` / `SameSite` session cookies so registered users can search and audit past scans by filename, verdict, or SHA-256 hash.
* **Chrome / Edge Browser Extension (`extension/` — Manifest V3):**
  * **Automatic Tab Interception (`background.js`, `content.js`):** Monitors opened PDF tabs in real time, queries the configured backend API, and injects a sleek floating verdict panel directly onto the page showing the security verdict, file size, SHA-256 hash, and complete 31-feature table.
  * **Multi-Tab Extension Popup (`popup.html`, `popup.js`):** Provides dedicated tabs for manual file scanning, direct CDR cleaning, user scan history, account login, and backend server configuration complete with a live latency **Ping** diagnostic button (~25 ms local round-trip).

---

## 📂 Repository & Codebase Directory Map

```text
Project-PDF-Sentinel/
├── app.py                      # Main Flask web server, REST API routes, SHA-256 cache & 4-worker thread pool
├── config.py                   # Centralized settings: 50 MB upload cap, 500 KB sync threshold, cache & cookie flags
├── requirements.txt            # Pinned Python dependencies (Flask, Gunicorn, XGBoost, LightGBM, PyMuPDF, YARA)
├── runtime.txt                 # Target Python runtime specification (python-3.11.0)
├── TRAINING CODE.html          # Complete reproducible training notebook, validation grid search & SHAP export
├── LIVE_PREDICTION_SECURE.html # Standalone inference verification & diagnostic trace
├── database/
│   ├── __init__.py
│   ├── init_db.py              # SQLite schema creation script for user accounts and cached scan verdicts
│   ├── queries.py              # Parameterized SQLite queries for hash lookups, history search & persistence
│   ├── seed_db.py              # Database initialization and sample seeding helper
│   └── pdf_malware.db          # SQLite database storing scan verdicts, 31-feature vectors & threat reasons
├── models/
│   ├── __init__.py
│   ├── pipeline.py             # Hex-escape canonicalizer, bounded stream decoder, 31-feature extractor & ensemble
│   ├── explainer.py            # Rule-based Evidence-Fusion Engine, plain-English explanations & MITRE mapping
│   └── cdr.py                  # Content Disarm & Reconstruction sanitizer + garbage-collected PDF rebuilder
├── extension/
│   ├── manifest.json           # Manifest V3 extension manifest, permissions & service worker registration
│   ├── background.js           # Service worker handling automatic PDF tab detection & backend API requests
│   ├── content.js              # Injected DOM verdict banner and expandable 31-feature inspection overlay
│   ├── content.css             # Styling for the injected in-page verdict panel
│   ├── popup.html              # Five-tab extension popup interface (Scan, CDR, History, Account, Settings)
│   ├── popup.js                # Extension state management, backend URL configuration & connection ping test
│   ├── popup.css               # Dark-mode cybersecurity popup theme
│   ├── README.md               # Extension-specific architecture and loading guide
│   └── icons/                  # Extension icons across standard resolutions (16px, 32px, 48px, 128px)
├── templates/
│   ├── base.html               # Master Jinja2 layout template with navigation and shared assets
│   ├── home.html               # Landing page with benchmark metrics & 4-scenario attack simulator
│   ├── scan.html               # File upload workbench, verdict display, feature breakdown & CDR download
│   ├── history.html            # Searchable user scan history filtered by filename, verdict, or SHA-256
│   ├── login.html              # User sign-in page
│   └── signup.html             # User registration page
├── static/
│   ├── css/main.css            # Global portal stylesheets
│   └── js/
│       ├── main.js             # Landing page simulator and global UI interactions
│       ├── scan.js             # Drag-and-drop upload handler, async polling (>500 KB) & CDR download logic
│       └── history.js          # Client-side history filtering and search interactions
└── uploads/                    # Temporary staging directory for incoming and CDR-rebuilt PDF documents
```

---

## 🚀 Installation & Quickstart Guide

### 1. Clone the Repository & Set Up the Python Environment
```bash
git clone [https://github.com/Vedantjogi07/Project-PDF-Sentinel.git](https://github.com/Vedantjogi07/Project-PDF-Sentinel.git)
cd Project-PDF-Sentinel

python -m venv venv
# Activate on Windows:
venv\Scripts\activate
# Activate on Linux / macOS:
source venv/bin/activate

pip install -r requirements.txt
```

### 2. Initialize the SQLite Database & Start the Flask Server
```bash
python database/init_db.py
python app.py
```
Navigate to `http://127.0.0.1:5000` in your web browser to access the PDF Sentinel portal.

### 3. Load the Manifest V3 Browser Extension
1. Open Google Chrome or Microsoft Edge and go to `chrome://extensions` (or `edge://extensions`).
2. Enable **Developer mode** using the toggle in the top-right corner.
3. Click **Load unpacked** and select the `extension/` folder inside `Project-PDF-Sentinel`.
4. Pin **PDF Sentinel** to your browser toolbar, open the **Settings** tab inside the extension popup, confirm the backend URL (`http://127.0.0.1:5000` for local testing or your deployed Render HTTPS URL), and click **Ping** to verify connectivity.

---

## ⚠️ Transparent Scope Boundaries & Future Roadmap

In keeping with rigorous security engineering standards, PDF Sentinel explicitly documents the known limitations of the current prototype alongside concrete engineering upgrades planned for future releases:

* **External Corpus & Concept Drift Evaluation:** Current benchmark numbers reflect a stratified split of `CIC-Evasive-PDFMal2022` (which contains 32 near-duplicate sample clusters retained conservatively). Future work will evaluate the full end-to-end evidence-fusion pipeline against independent, externally labeled malware feeds using group-aware splitting to measure resilience against concept drift.
* **Real-Time Per-Scan SHAP Explanations:** SHAP feature attributions are currently generated offline for global model interpretability (`Fig. 3`), whereas live scan explanations are produced by deterministic rules in `models/explainer.py`. Integrating fast TreeSHAP waterfall attributions directly into the per-scan web and extension UI is scheduled for v2.
* **Whitelist-Based CDR & Automated Post-Sanitization Verification:** The current CDR module operates via blacklist removal of known dangerous keys and does not yet automatically re-scan the disarmed output or quantify visual layout fidelity. Planned upgrades will enforce mandatory post-CDR re-scanning and transition toward strict whitelist document reconstruction.
* **Privacy-First Hash Pre-Check & Host Permission Hardening:** When automatic tab scanning is active in the extension, opened PDFs are uploaded to the configured backend server. Future releases will implement a two-step privacy protocol—querying the SHA-256 hash cache first and requesting explicit user confirmation before uploading unknown documents to remote hosts—alongside narrowed host permissions and hardened production CORS policies.

---

## 📚 Citation

If you use **PDF Sentinel** in academic research, benchmarks, or security engineering projects, please cite our IEEE implementation paper:

```bibtex
@inproceedings{jogi2026pdfsentinel,
  title={PDF Sentinel: An Explainable, Evidence-Fused System for Detecting Malicious PDFs and Rebuilding Safe Copies},
  author={Jogi, Vedant and Patil, Sairaj and Kakde, Onkar and Mathpati, Sanket and Pawar, Kusumlata and Sawarkar, Supriya},
  booktitle={Department of Information Technology, JSPM's Rajarshi Shahu College of Engineering},
  address={Pune, India},
  year={2026}
}
```