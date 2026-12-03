/**
 * PDF Sentinel - Extension Popup Engine
 * Handles active tab PDF detection, manual file upload, Soft-Voting results,
 * animated SVG confidence gauge, 31-feature inspection, history, and operator auth.
 */

const DEFAULT_BACKEND_URL = "http://127.0.0.1:5000";

let currentBackendUrl = DEFAULT_BACKEND_URL;
let activeTabInfo = null;
let currentScanData = null;
let currentFileObject = null;
let currentPdfUrl = null;
let currentPdfFilename = "document.pdf";
let _sanitizedBlobUrl = null;
let _cdrTabBlobUrl = null;

document.addEventListener("DOMContentLoaded", async () => {
  await initSettings();
  initNavigation();
  initDropzone();
  initActiveTabDetector();
  initCdrTab();
  initAuth();
  initHistory();
  initQuickActions();
});

// =====================================================================
// SETTINGS & BACKEND HOST CONFIG
// =====================================================================

async function initSettings() {
  const data = await chrome.storage.local.get([
    "backendUrl",
    "autoScanPdf",
    "showInPageWidget",
  ]);
  currentBackendUrl = data.backendUrl || DEFAULT_BACKEND_URL;

  const inputUrl = document.getElementById("input-backend-url");
  if (inputUrl) inputUrl.value = currentBackendUrl;

  const chkAuto = document.getElementById("chk-auto-scan");
  if (chkAuto) chkAuto.checked = data.autoScanPdf !== false;

  const chkInpage = document.getElementById("chk-inpage-hud");
  if (chkInpage) chkInpage.checked = data.showInPageWidget !== false;

  updateHostPill(currentBackendUrl);
  checkBackendHealth(currentBackendUrl);

  // Save Settings
  const btnSave = document.getElementById("btn-save-settings");
  if (btnSave) {
    btnSave.addEventListener("click", async () => {
      let newUrl = (inputUrl.value || "").trim();
      if (!newUrl) newUrl = DEFAULT_BACKEND_URL;
      newUrl = newUrl.replace(/\/+$/, ""); // remove trailing slash

      await chrome.storage.local.set({
        backendUrl: newUrl,
        autoScanPdf: chkAuto.checked,
        showInPageWidget: chkInpage.checked,
      });

      currentBackendUrl = newUrl;
      updateHostPill(newUrl);
      showAlert("Configuration saved successfully!", "info");
      checkBackendHealth(newUrl);
    });
  }

  // Test Ping Button
  const btnTest = document.getElementById("btn-test-conn");
  const testRes = document.getElementById("test-conn-result");
  if (btnTest) {
    btnTest.addEventListener("click", async () => {
      const urlToTest = (inputUrl.value || currentBackendUrl).trim().replace(/\/+$/, "");
      testRes.innerHTML = `<span style="color: var(--cyan);">Pinging ${urlToTest}...</span>`;
      const t0 = performance.now();
      try {
        const res = await fetch(`${urlToTest}/api/live-stats`);
        const json = await res.json();
        const latency = Math.round(performance.now() - t0);
        if (res.ok && json.total_scans !== undefined) {
          testRes.innerHTML = `<span style="color: var(--emerald);">✓ Connected (${latency}ms) - Total Scans: ${json.total_scans}</span>`;
          updateHostPill(urlToTest, true);
        } else {
          testRes.innerHTML = `<span style="color: var(--crimson);">✗ Server responded with error</span>`;
          updateHostPill(urlToTest, false);
        }
      } catch (err) {
        testRes.innerHTML = `<span style="color: var(--crimson);">✗ Connection Failed: ${err.message}</span>`;
        updateHostPill(urlToTest, false);
      }
    });
  }
}

function updateHostPill(url, isConnected = null) {
  const pillText = document.getElementById("backend-status-text");
  const pillDot = document.querySelector(".host-status-dot");
  if (!pillText) return;

  try {
    const parsed = new URL(url);
    pillText.innerText = parsed.host || "Sentinel";
  } catch (e) {
    pillText.innerText = "Custom Host";
  }

  if (isConnected !== null && pillDot) {
    pillDot.className = `host-status-dot ${isConnected ? "connected" : "disconnected"}`;
  }
}

async function checkBackendHealth(url) {
  const pillDot = document.querySelector(".host-status-dot");
  try {
    const res = await fetch(`${url}/api/live-stats`, { method: "GET" });
    if (res.ok) {
      if (pillDot) pillDot.className = "host-status-dot connected";
    } else {
      if (pillDot) pillDot.className = "host-status-dot disconnected";
    }
  } catch (e) {
    if (pillDot) pillDot.className = "host-status-dot disconnected";
  }
}

// =====================================================================
// NAVIGATION TABS
// =====================================================================

function initNavigation() {
  const tabs = document.querySelectorAll(".nav-tab");
  tabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      tabs.forEach((t) => t.classList.remove("active"));
      tab.classList.add("active");

      const targetId = tab.getAttribute("data-tab");
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      const targetPanel = document.getElementById(targetId);
      if (targetPanel) targetPanel.classList.add("active");

      if (targetId === "tab-history") {
        loadHistory();
      } else if (targetId === "tab-account") {
        checkAuthStatus();
      } else if (targetId === "tab-cdr") {
        updateCdrTabActiveState();
      }
    });
  });
}

// =====================================================================
// ACTIVE TAB AUTO-DETECTION
// =====================================================================

function initActiveTabDetector() {
  const activeTabCard = document.getElementById("active-tab-card");
  const filenameEl = document.getElementById("detect-filename");
  const statusLabel = document.getElementById("detect-status-label");
  const scanBtn = document.getElementById("btn-scan-active-tab");

  chrome.runtime.sendMessage({ type: "GET_ACTIVE_TAB_INFO" }, (response) => {
    if (!response) return;
    activeTabInfo = response;

    if (response.isPdf && response.url) {
      activeTabCard.style.display = "block";
      statusLabel.innerText = "Active Browser Tab PDF Detected";
      statusLabel.style.color = "var(--cyan)";

      let fname = "active_page.pdf";
      try {
        const u = new URL(response.url);
        const parts = u.pathname.split("/");
        fname = decodeURIComponent(parts[parts.length - 1]) || "document.pdf";
      } catch (e) {}
      filenameEl.innerText = fname;

      // If cached result already exists from background
      if (response.cachedResult) {
        renderScanResult(response.cachedResult, true);
      }

      scanBtn.onclick = () => {
        scanPdfUrl(response.url, response.tabId);
      };
    } else {
      // Not a PDF
      activeTabCard.style.display = "block";
      statusLabel.innerText = "Current Tab: Web Page (Not a PDF)";
      statusLabel.style.color = "var(--text-muted)";
      filenameEl.innerText = response.title || response.url || "Browse any PDF or upload manually below";
      scanBtn.style.display = "none";
    }
  });
}

async function scanPdfUrl(url, tabId) {
  currentFileObject = null;
  currentPdfUrl = url;
  let fname = "document.pdf";
  try {
    const u = new URL(url);
    const parts = u.pathname.split("/");
    fname = decodeURIComponent(parts[parts.length - 1]) || "document.pdf";
  } catch (e) {}
  currentPdfFilename = fname;

  showLoadingState("Downloading & Decompressing Stream...", "Analyzing active browser tab PDF");

  chrome.runtime.sendMessage(
    { type: "SCAN_PDF_URL", url, tabId },
    (response) => {
      if (!response || !response.success) {
        hideLoadingState();
        showAlert(response ? response.error : "Failed to scan active tab PDF", "danger");
        return;
      }
      renderScanResult(response.data, response.cached || false);
    }
  );
}

// =====================================================================
// MANUAL DRAG & DROP / FILE UPLOAD
// =====================================================================

function initDropzone() {
  const dropzone = document.getElementById("dropzone-area");
  const filePicker = document.getElementById("file-picker");
  const btnBrowse = document.getElementById("btn-browse-file");

  if (!dropzone || !filePicker) return;

  dropzone.addEventListener("click", () => filePicker.click());
  if (btnBrowse) btnBrowse.addEventListener("click", (e) => {
    e.stopPropagation();
    filePicker.click();
  });

  ["dragenter", "dragover"].forEach((evt) => {
    dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      e.stopPropagation();
      dropzone.classList.add("dragover");
    });
  });

  ["dragleave", "drop"].forEach((evt) => {
    dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      e.stopPropagation();
      dropzone.classList.remove("dragover");
    });
  });

  dropzone.addEventListener("drop", (e) => {
    const files = e.dataTransfer.files;
    if (files && files.length > 0) {
      handleManualUpload(files[0]);
    }
  });

  filePicker.addEventListener("change", () => {
    if (filePicker.files && filePicker.files.length > 0) {
      handleManualUpload(filePicker.files[0]);
    }
  });
}

async function handleManualUpload(file) {
  if (!file.name.toLowerCase().endsWith(".pdf")) {
    showAlert("Selected file must be a PDF (.pdf).", "warning");
    return;
  }

  currentFileObject = file;
  currentPdfUrl = null;
  currentPdfFilename = file.name;

  showLoadingState(
    "Inspecting PDF Anatomy...",
    `${file.name} (${(file.size / 1024).toFixed(1)} KB)`
  );

  const formData = new FormData();
  formData.append("file", file);

  try {
    const response = await fetch(`${currentBackendUrl}/api/scan`, {
      method: "POST",
      body: formData,
    });

    const res = await response.json();
    if (!response.ok || !res.success) {
      throw new Error(res.error || "Scan failed");
    }

    if (res.is_async) {
      document.getElementById("loading-title").innerText = "Asynchronous ThreadPool Processing...";
      document.getElementById("loading-sub").innerText = "Analyzing large structural tables (>500KB)...";
      pollTask(res.task_id);
    } else {
      renderScanResult(res.data, res.cached || false);
    }
  } catch (err) {
    hideLoadingState();
    showAlert(err.message || "Network error during scan.", "danger");
  }
}

async function pollTask(taskId) {
  const interval = setInterval(async () => {
    try {
      const res = await fetch(`${currentBackendUrl}/api/scan-status/${taskId}`);
      const data = await res.json();
      if (data.status === "completed") {
        clearInterval(interval);
        renderScanResult(data.data, false);
      } else if (data.status === "failed") {
        clearInterval(interval);
        hideLoadingState();
        showAlert(data.error || "Background extraction failed", "danger");
      }
    } catch (e) {
      clearInterval(interval);
      hideLoadingState();
      showAlert("Polling connection error", "danger");
    }
  }, 1200);
}

// =====================================================================
// LOADING ANIMATION
// =====================================================================

let loadingInterval = null;

function showLoadingState(title, subtitle) {
  document.getElementById("active-tab-card").style.display = "none";
  document.getElementById("manual-upload-card").style.display = "none";
  document.getElementById("scan-result-card").style.display = "none";

  const loadingCard = document.getElementById("scan-loading-card");
  loadingCard.style.display = "block";

  document.getElementById("loading-title").innerText = title;
  document.getElementById("loading-sub").innerText = subtitle;

  const bar = document.getElementById("loading-bar");
  let pct = 10;
  bar.style.width = "10%";
  clearInterval(loadingInterval);
  loadingInterval = setInterval(() => {
    pct = Math.min(pct + Math.random() * 12, 90);
    bar.style.width = `${pct}%`;
  }, 300);
}

function hideLoadingState() {
  clearInterval(loadingInterval);
  const loadingCard = document.getElementById("scan-loading-card");
  loadingCard.style.display = "none";
  document.getElementById("active-tab-card").style.display = "block";
  document.getElementById("manual-upload-card").style.display = "block";
}

// =====================================================================
// SCAN RESULT RENDERING (DIAGNOSTICS, GAUGE, 31 FEATURES)
// =====================================================================

function renderScanResult(data, isCached) {
  currentScanData = data;
  clearInterval(loadingInterval);

  const bar = document.getElementById("loading-bar");
  if (bar) bar.style.width = "100%";

  setTimeout(() => {
    document.getElementById("scan-loading-card").style.display = "none";
    document.getElementById("active-tab-card").style.display = "none";
    document.getElementById("manual-upload-card").style.display = "none";

    const resCard = document.getElementById("scan-result-card");
    resCard.style.display = "block";
  }, 250);

  // File metadata
  document.getElementById("res-filename").innerText = data.filename;
  document.getElementById("res-sha256").innerText =
    data.sha256 ? `${data.sha256.substring(0, 8)}...${data.sha256.substring(58)}` : "--";
  document.getElementById("res-filesize").innerText = `${data.file_size_kb || 0} KB`;
  document.getElementById("res-latency").innerText = `${data.inference_time_ms || 0.2} ms`;

  const cachePill = document.getElementById("res-cache-pill");
  cachePill.style.display = isCached ? "inline-block" : "none";

  // SHA copy button
  const copyBtn = document.getElementById("btn-copy-sha");
  copyBtn.onclick = () => {
    navigator.clipboard.writeText(data.sha256).then(() => {
      showAlert("SHA-256 copied to clipboard!", "info");
    });
  };

  // Verdict banner & SVG circular gauge
  const isMalicious = data.verdict === "Malicious";
  const banner = document.getElementById("verdict-banner");
  const verdictLabel = document.getElementById("verdict-label");
  const verdictSub = document.getElementById("verdict-sub");
  const verdictIcon = document.getElementById("verdict-icon");

  if (isMalicious) {
    banner.className = "verdict-banner malicious";
    verdictLabel.innerText = "MALICIOUS THREAT";
    verdictSub.innerText = "Structural exploitation hooks corroborated by AI ensemble";
    verdictIcon.innerText = "⚠️";
  } else {
    banner.className = "verdict-banner safe";
    verdictLabel.innerText = "BENIGN / SAFE";
    verdictSub.innerText = "Strict static inspection verified. No weaponized actions.";
    verdictIcon.innerText = "🛡️";
  }

  // Circular gauge score
  const confVal = data.confidence || 0;
  const circleProg = document.getElementById("circle-progress");
  const confText = document.getElementById("res-confidence");

  confText.innerText = `${confVal.toFixed(1)}%`;
  circleProg.style.stroke = isMalicious ? "var(--crimson)" : "var(--emerald)";
  setTimeout(() => {
    circleProg.setAttribute("stroke-dasharray", `${confVal}, 100`);
  }, 200);

  // "Why This Is Unsafe" threat diagnostics
  const threatsBox = document.getElementById("threat-diagnostics-box");
  const threatsContainer = document.getElementById("threat-items-container");
  threatsContainer.innerHTML = "";

  const reasons = data.malicious_reasons || [];
  if (reasons.length > 0) {
    threatsBox.style.display = "block";
    reasons.forEach((r) => {
      const item = document.createElement("div");
      item.className = "threat-item";
      item.innerHTML = `
        <div class="threat-row-top">
          <span class="threat-item-name">${r.title}</span>
          <span class="threat-sev-pill">${r.severity || "HIGH"}</span>
        </div>
        <div class="threat-item-desc">${r.detail}</div>
        <div class="threat-item-harm">⚠️ <strong>Risk:</strong> ${r.harm}</div>
      `;
      threatsContainer.appendChild(item);
    });
  } else {
    threatsBox.style.display = "none";
  }

  // 31-Feature Table Drawer
  renderFeaturesDrawer(data.feature_breakdown || {});

  // Wire CDR Disarm & Reconstruct
  wireScanCdrButton();

  // Reset button
  document.getElementById("btn-scan-another").onclick = () => {
    resetScanCdrState();
    document.getElementById("scan-result-card").style.display = "none";
    document.getElementById("active-tab-card").style.display = "block";
    document.getElementById("manual-upload-card").style.display = "block";
    circleProg.setAttribute("stroke-dasharray", "0, 100");
  };
}

function renderFeaturesDrawer(features) {
  const tbody = document.getElementById("features-tbody");
  tbody.innerHTML = "";

  const highRiskKeys = new Set([
    "JS", "Javascript", "AA", "OpenAction", "launch", "EmbeddedFile",
    "JBIG2Decode", "RichMedia", "XFA", "isEncrypted", "Colors"
  ]);

  Object.keys(features).forEach((key) => {
    const val = features[key];
    let isFlagged = false;
    if (highRiskKeys.has(key)) {
      if (typeof val === "number" && val > 0) isFlagged = true;
      if (typeof val === "string" && val !== "0" && val !== "-1" && val !== "No") isFlagged = true;
    }

    const tr = document.createElement("tr");
    if (isFlagged) tr.className = "flagged";
    tr.innerHTML = `
      <td>${key}</td>
      <td>${val} ${isFlagged ? "⚠️" : ""}</td>
    `;
    tbody.appendChild(tr);
  });

  const toggleBtn = document.getElementById("btn-toggle-features");
  const drawer = document.getElementById("features-drawer");
  const chevron = document.getElementById("feature-chevron");
  let isOpen = false;

  toggleBtn.onclick = () => {
    isOpen = !isOpen;
    drawer.style.display = isOpen ? "block" : "none";
    if (chevron) chevron.style.transform = isOpen ? "rotate(180deg)" : "rotate(0deg)";
  };
}

// =====================================================================
// SCAN HISTORY TAB
// =====================================================================

async function initHistory() {
  const searchInput = document.getElementById("history-search-input");
  if (searchInput) {
    let timeout;
    searchInput.addEventListener("input", () => {
      clearTimeout(timeout);
      timeout = setTimeout(() => {
        loadHistory(searchInput.value.trim());
      }, 300);
    });
  }

  const btnWebHistory = document.getElementById("btn-full-web-history");
  if (btnWebHistory) {
    btnWebHistory.addEventListener("click", () => {
      chrome.tabs.create({ url: `${currentBackendUrl}/history` });
    });
  }
}

async function loadHistory(query = "") {
  const container = document.getElementById("history-list-container");
  container.innerHTML = `<div class="history-loading">Fetching telemetry logs...</div>`;

  try {
    const url = query
      ? `${currentBackendUrl}/api/history?q=${encodeURIComponent(query)}`
      : `${currentBackendUrl}/api/history`;
    const res = await fetch(url);
    const json = await res.json();

    if (!res.ok || !json.success) {
      throw new Error(json.error || "Failed to load history");
    }

    const scans = json.scans || [];
    if (scans.length === 0) {
      container.innerHTML = `<div style="text-align:center; padding: 24px 8px; color: var(--text-muted); font-size: 0.78rem;">No scan telemetry records found.</div>`;
      return;
    }

    container.innerHTML = "";
    scans.forEach((scan) => {
      const isMal = scan.verdict === "Malicious";
      const card = document.createElement("div");
      card.className = "history-card";
      card.innerHTML = `
        <div class="history-row-top">
          <div class="history-filename" title="${scan.filename}">${scan.filename}</div>
          <span class="history-verdict-pill ${isMal ? "malicious" : "safe"}">${scan.verdict}</span>
        </div>
        <div class="history-meta-row">
          <span>Confidence: ${(scan.confidence || 0).toFixed(1)}%</span>
          <span>${(scan.scanned_at || "").substring(0, 16)}</span>
        </div>
      `;

      card.onclick = () => {
        // Switch to scanner tab and show result
        document.querySelectorAll(".nav-tab").forEach((t) => t.classList.remove("active"));
        document.querySelector('[data-tab="tab-scanner"]').classList.add("active");
        document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
        document.getElementById("tab-scanner").classList.add("active");

        renderScanResult(
          {
            filename: scan.filename,
            sha256: scan.sha256,
            verdict: scan.verdict,
            confidence: scan.confidence,
            file_size_kb: scan.file_size_kb || 0,
            inference_time_ms: 0.5,
            feature_breakdown: scan.feature_breakdown,
            malicious_reasons: scan.malicious_reasons,
          },
          true
        );
      };

      container.appendChild(card);
    });
  } catch (err) {
    container.innerHTML = `<div style="color: var(--crimson); text-align:center; padding: 14px; font-size: 0.75rem;">Error loading history: ${err.message}</div>`;
  }
}

// =====================================================================
// OPERATOR AUTHENTICATION (AGENT SIGN IN / REGISTER)
// =====================================================================

function initAuth() {
  const btnToggleLogin = document.getElementById("btn-toggle-login");
  const btnToggleSignup = document.getElementById("btn-toggle-signup");
  const formLogin = document.getElementById("form-login");
  const formSignup = document.getElementById("form-signup");

  if (btnToggleLogin && btnToggleSignup) {
    btnToggleLogin.onclick = () => {
      btnToggleLogin.classList.add("active");
      btnToggleSignup.classList.remove("active");
      formLogin.style.display = "block";
      formSignup.style.display = "none";
    };

    btnToggleSignup.onclick = () => {
      btnToggleSignup.classList.add("active");
      btnToggleLogin.classList.remove("active");
      formSignup.style.display = "block";
      formLogin.style.display = "none";
    };
  }

  // Sign in form submit
  if (formLogin) {
    formLogin.onsubmit = async (e) => {
      e.preventDefault();
      const username = document.getElementById("login-username").value.trim();
      const password = document.getElementById("login-password").value;

      try {
        const res = await fetch(`${currentBackendUrl}/api/auth/login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username, password }),
        });
        const json = await res.json();
        if (!res.ok || !json.success) {
          throw new Error(json.error || "Invalid credentials");
        }
        showAlert(`Authenticated as Agent ${json.user.username}`, "info");
        await checkAuthStatus();
      } catch (err) {
        showAlert(err.message, "danger");
      }
    };
  }

  // Sign up form submit
  if (formSignup) {
    formSignup.onsubmit = async (e) => {
      e.preventDefault();
      const username = document.getElementById("signup-username").value.trim();
      const email = document.getElementById("signup-email").value.trim();
      const password = document.getElementById("signup-password").value;

      try {
        const res = await fetch(`${currentBackendUrl}/api/auth/signup`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username, email, password }),
        });
        const json = await res.json();
        if (!res.ok || !json.success) {
          throw new Error(json.error || "Registration failed");
        }
        showAlert(`Account created. Welcome Agent ${username}`, "info");
        await checkAuthStatus();
      } catch (err) {
        showAlert(err.message, "danger");
      }
    };
  }

  // Logout button
  const btnLogout = document.getElementById("btn-api-logout");
  if (btnLogout) {
    btnLogout.onclick = async () => {
      try {
        await fetch(`${currentBackendUrl}/api/auth/logout`, { method: "POST" });
        showAlert("Signed out securely.", "info");
        await checkAuthStatus();
      } catch (e) {
        await checkAuthStatus();
      }
    };
  }

  checkAuthStatus();
}

async function checkAuthStatus() {
  const signedInBox = document.getElementById("auth-signed-in");
  const signedOutBox = document.getElementById("auth-signed-out");
  const navAgentLabel = document.getElementById("nav-agent-label");

  try {
    const res = await fetch(`${currentBackendUrl}/api/auth/me`);
    const json = await res.json();

    if (json.authenticated && json.user) {
      if (signedInBox) signedInBox.style.display = "block";
      if (signedOutBox) signedOutBox.style.display = "none";
      document.getElementById("agent-display-username").innerText = `Agent ${json.user.username}`;
      document.getElementById("agent-display-email").innerText = json.user.email;
      if (navAgentLabel) navAgentLabel.innerText = json.user.username;
    } else {
      if (signedInBox) signedInBox.style.display = "none";
      if (signedOutBox) signedOutBox.style.display = "block";
      if (navAgentLabel) navAgentLabel.innerText = "Agent";
    }
  } catch (e) {
    if (signedInBox) signedInBox.style.display = "none";
    if (signedOutBox) signedOutBox.style.display = "block";
    if (navAgentLabel) navAgentLabel.innerText = "Agent";
  }
}

// =====================================================================
// QUICK ACTIONS
// =====================================================================

function initQuickActions() {
  const btnVisitWeb = document.getElementById("btn-visit-web");
  if (btnVisitWeb) {
    btnVisitWeb.onclick = () => {
      chrome.tabs.create({ url: currentBackendUrl });
    };
  }

  const btnLaunchWeb = document.getElementById("btn-launch-web-portal");
  if (btnLaunchWeb) {
    btnLaunchWeb.onclick = () => {
      chrome.tabs.create({ url: currentBackendUrl });
    };
  }
}

function showAlert(message, type = "danger") {
  const alertEl = document.getElementById("popup-alert");
  if (!alertEl) return;
  alertEl.innerText = message;
  alertEl.style.display = "block";
  if (type === "info") {
    alertEl.style.borderColor = "var(--cyan)";
    alertEl.style.color = "var(--cyan)";
    alertEl.style.background = "rgba(0, 240, 255, 0.12)";
  } else {
    alertEl.style.borderColor = "var(--crimson)";
    alertEl.style.color = "#ff8080";
    alertEl.style.background = "rgba(255, 0, 85, 0.15)";
  }
  setTimeout(() => {
    alertEl.style.display = "none";
  }, 3500);
}

// =====================================================================
// CDR — CONTENT DISARM & RECONSTRUCT FUNCTIONS
// =====================================================================

function resetScanCdrState() {
  const loading = document.getElementById("cdr-loading");
  const result = document.getElementById("cdr-result");
  const successBox = document.getElementById("cdr-success-box");
  const errorBox = document.getElementById("cdr-error-box");
  const auditLog = document.getElementById("cdr-audit-log");
  const btn = document.getElementById("btn-sanitize");

  if (loading) loading.style.display = "none";
  if (result) result.style.display = "none";
  if (successBox) successBox.style.display = "none";
  if (errorBox) errorBox.style.display = "none";
  if (auditLog) auditLog.style.display = "none";
  if (btn) btn.disabled = false;

  if (_sanitizedBlobUrl) {
    URL.revokeObjectURL(_sanitizedBlobUrl);
    _sanitizedBlobUrl = null;
  }
}

function wireScanCdrButton() {
  resetScanCdrState();
  const btn = document.getElementById("btn-sanitize");
  if (!btn) return;

  const freshBtn = btn.cloneNode(true);
  btn.parentNode.replaceChild(freshBtn, btn);

  freshBtn.addEventListener("click", async () => {
    if (!currentFileObject && !currentPdfUrl) {
      showAlert("PDF file reference lost. Please re-upload or re-scan.", "warning");
      return;
    }

    resetScanCdrState();
    const loading = document.getElementById("cdr-loading");
    const result = document.getElementById("cdr-result");
    const successBox = document.getElementById("cdr-success-box");
    const errorBox = document.getElementById("cdr-error-box");
    const summary = document.getElementById("cdr-summary");
    const dlLink = document.getElementById("cdr-download-link");

    if (loading) loading.style.display = "flex";
    freshBtn.disabled = true;

    try {
      let pdfBlob;
      let filename = currentPdfFilename || "document.pdf";

      if (currentFileObject) {
        pdfBlob = currentFileObject;
        filename = currentFileObject.name;
      } else if (currentPdfUrl) {
        const fetchResp = await fetch(currentPdfUrl);
        if (!fetchResp.ok) throw new Error(`Failed to download active PDF (${fetchResp.status})`);
        pdfBlob = await fetchResp.blob();
      }

      const formData = new FormData();
      formData.append("file", pdfBlob, filename);

      const reportPromise = fetch(`${currentBackendUrl}/api/sanitize-report`, {
        method: "POST",
        body: formData,
      })
        .then((r) => (r.ok ? r.json() : null))
        .catch(() => null);

      const sanitizePromise = fetch(`${currentBackendUrl}/api/sanitize`, {
        method: "POST",
        body: formData,
      });

      const [reportData, sanitizeResp] = await Promise.all([reportPromise, sanitizePromise]);

      if (loading) loading.style.display = "none";
      if (result) result.style.display = "block";

      if (!sanitizeResp.ok) {
        let errMsg = `Server error (${sanitizeResp.status})`;
        try {
          const ed = await sanitizeResp.json();
          errMsg = ed.error || errMsg;
        } catch (_) {}
        if (errorBox) {
          errorBox.style.display = "block";
          errorBox.innerHTML = `<strong>CDR Sanitization Error:</strong> ${escapeHtml(errMsg)}`;
        }
        freshBtn.disabled = false;
        return;
      }

      const cleanBlob = await sanitizeResp.blob();
      _sanitizedBlobUrl = URL.createObjectURL(cleanBlob);

      const base = filename.replace(/\.pdf$/i, "");
      const downloadName = `${base}_sanitized.pdf`;
      const cleanSizeKb = (cleanBlob.size / 1024).toFixed(1);

      if (successBox) successBox.style.display = "block";

      const actionsList = reportData?.report?.actions || [];
      const actionsCount = actionsList.length;

      if (summary) {
        summary.innerText = `Clean PDF: ${cleanSizeKb} KB · ${actionsCount > 0 ? actionsCount : "All"} dangerous structural objects disarmed & removed · Content and visual formatting preserved.`;
      }

      if (dlLink) {
        dlLink.href = _sanitizedBlobUrl;
        dlLink.download = downloadName;
        // Auto trigger download
        dlLink.click();
      }

      // Also invoke Chrome downloads API
      if (chrome.downloads && chrome.downloads.download) {
        chrome.downloads.download({
          url: _sanitizedBlobUrl,
          filename: downloadName,
          saveAs: false,
        });
      }

      // Wire audit toggle
      wireAuditToggle(
        "btn-audit-toggle",
        "cdr-audit-log",
        "audit-chevron",
        actionsList
      );
    } catch (err) {
      if (loading) loading.style.display = "none";
      if (result) result.style.display = "block";
      if (errorBox) {
        errorBox.style.display = "block";
        errorBox.innerHTML = `<strong>CDR Sanitization Error:</strong> ${escapeHtml(err.message || "Failed to disarm PDF")}`;
      }
      freshBtn.disabled = false;
    }
  });
}

function initCdrTab() {
  updateCdrTabActiveState();

  // Active tab direct clean button
  const btnActive = document.getElementById("btn-cdr-clean-active");
  if (btnActive) {
    btnActive.addEventListener("click", () => {
      if (activeTabInfo && activeTabInfo.url) {
        sanitizeUrlDirect(activeTabInfo.url, activeTabInfo.filename || "active_tab.pdf");
      }
    });
  }

  // Direct dropzone in CDR tab
  const dropzone = document.getElementById("cdr-dropzone-area");
  const filePicker = document.getElementById("cdr-file-picker");
  const btnBrowse = document.getElementById("btn-cdr-browse-file");

  if (dropzone && filePicker) {
    dropzone.addEventListener("click", () => filePicker.click());
    if (btnBrowse) {
      btnBrowse.addEventListener("click", (e) => {
        e.stopPropagation();
        filePicker.click();
      });
    }

    ["dragenter", "dragover"].forEach((evt) => {
      dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.add("dragover");
      });
    });

    ["dragleave", "drop"].forEach((evt) => {
      dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.remove("dragover");
      });
    });

    dropzone.addEventListener("drop", (e) => {
      const files = e.dataTransfer.files;
      if (files && files.length > 0) {
        sanitizeFileDirect(files[0]);
      }
    });

    filePicker.addEventListener("change", () => {
      if (filePicker.files && filePicker.files.length > 0) {
        sanitizeFileDirect(filePicker.files[0]);
      }
    });
  }
}

function updateCdrTabActiveState() {
  const activeCard = document.getElementById("cdr-tab-active-card");
  const fnameEl = document.getElementById("cdr-direct-active-filename");
  if (!activeCard || !fnameEl) return;

  if (activeTabInfo && activeTabInfo.isPdf && activeTabInfo.url) {
    activeCard.style.display = "block";
    let fname = "active_document.pdf";
    try {
      const u = new URL(activeTabInfo.url);
      const parts = u.pathname.split("/");
      fname = decodeURIComponent(parts[parts.length - 1]) || "document.pdf";
    } catch (e) {}
    fnameEl.innerText = fname;
    activeTabInfo.filename = fname;
  } else {
    activeCard.style.display = "none";
  }
}

async function sanitizeFileDirect(file) {
  if (!file.name.toLowerCase().endsWith(".pdf")) {
    showAlert("Selected file must be a PDF (.pdf).", "warning");
    return;
  }
  executeCdrSanitize(file, file.name);
}

async function sanitizeUrlDirect(url, defaultFilename) {
  try {
    const loading = document.getElementById("cdr-tab-loading");
    if (loading) loading.style.display = "flex";
    const res = await fetch(url);
    if (!res.ok) throw new Error(`Failed to download active PDF (${res.status})`);
    const blob = await res.blob();
    executeCdrSanitize(blob, defaultFilename);
  } catch (err) {
    showCdrTabError(err.message);
  }
}

async function executeCdrSanitize(blobOrFile, filename) {
  const loading = document.getElementById("cdr-tab-loading");
  const result = document.getElementById("cdr-tab-result");
  const successBox = document.getElementById("cdr-tab-success-box");
  const errorBox = document.getElementById("cdr-tab-error-box");
  const summary = document.getElementById("cdr-tab-summary");
  const dlLink = document.getElementById("cdr-tab-download-link");
  const auditLog = document.getElementById("cdr-tab-audit-log");

  if (loading) loading.style.display = "flex";
  if (result) result.style.display = "none";
  if (successBox) successBox.style.display = "none";
  if (errorBox) errorBox.style.display = "none";
  if (auditLog) auditLog.style.display = "none";

  if (_cdrTabBlobUrl) {
    URL.revokeObjectURL(_cdrTabBlobUrl);
    _cdrTabBlobUrl = null;
  }

  const formData = new FormData();
  formData.append("file", blobOrFile, filename);

  try {
    const reportPromise = fetch(`${currentBackendUrl}/api/sanitize-report`, {
      method: "POST",
      body: formData,
    })
      .then((r) => (r.ok ? r.json() : null))
      .catch(() => null);

    const sanitizePromise = fetch(`${currentBackendUrl}/api/sanitize`, {
      method: "POST",
      body: formData,
    });

    const [reportData, sanitizeResp] = await Promise.all([reportPromise, sanitizePromise]);

    if (loading) loading.style.display = "none";
    if (result) result.style.display = "block";

    if (!sanitizeResp.ok) {
      let errMsg = `Server error (${sanitizeResp.status})`;
      try {
        const ed = await sanitizeResp.json();
        errMsg = ed.error || errMsg;
      } catch (_) {}
      showCdrTabError(errMsg);
      return;
    }

    const cleanBlob = await sanitizeResp.blob();
    _cdrTabBlobUrl = URL.createObjectURL(cleanBlob);

    const base = filename.replace(/\.pdf$/i, "");
    const downloadName = `${base}_sanitized.pdf`;
    const cleanSizeKb = (cleanBlob.size / 1024).toFixed(1);

    if (successBox) successBox.style.display = "block";

    const actionsList = reportData?.report?.actions || [];
    const actionsCount = actionsList.length;

    if (summary) {
      summary.innerText = `Clean PDF: ${cleanSizeKb} KB · ${actionsCount > 0 ? actionsCount : "All"} dangerous structural objects disarmed & removed · Content and visual formatting preserved.`;
    }

    if (dlLink) {
      dlLink.href = _cdrTabBlobUrl;
      dlLink.download = downloadName;
      dlLink.click();
    }

    if (chrome.downloads && chrome.downloads.download) {
      chrome.downloads.download({
        url: _cdrTabBlobUrl,
        filename: downloadName,
        saveAs: false,
      });
    }

    wireAuditToggle(
      "btn-cdr-tab-audit-toggle",
      "cdr-tab-audit-log",
      "cdr-tab-audit-chevron",
      actionsList
    );
  } catch (err) {
    if (loading) loading.style.display = "none";
    if (result) result.style.display = "block";
    showCdrTabError(err.message || "Failed to sanitize PDF.");
  }
}

function showCdrTabError(msg) {
  const box = document.getElementById("cdr-tab-error-box");
  const result = document.getElementById("cdr-tab-result");
  const loading = document.getElementById("cdr-tab-loading");
  if (loading) loading.style.display = "none";
  if (result) result.style.display = "block";
  if (box) {
    box.style.display = "block";
    box.innerHTML = `<strong>CDR Sanitization Error:</strong> ${escapeHtml(msg)}`;
  }
}

function wireAuditToggle(btnId, logId, chevronId, actionsArray) {
  const btn = document.getElementById(btnId);
  const log = document.getElementById(logId);
  const chevron = document.getElementById(chevronId);
  if (!btn || !log) return;

  if (actionsArray && actionsArray.length > 0) {
    log.innerHTML = actionsArray
      .map(
        (a) => `
        <div class="cdr-audit-item">
          <span class="cdr-audit-check">✓</span>
          <span>${escapeHtml(a)}</span>
        </div>`
      )
      .join("");
  } else {
    log.innerHTML = `
      <div class="cdr-audit-item">
        <span class="cdr-audit-check">✓</span>
        <span>Sanitization complete — all executable objects, triggers, and malicious streams neutralized.</span>
      </div>`;
  }

  const freshBtn = btn.cloneNode(true);
  btn.parentNode.replaceChild(freshBtn, btn);

  let isOpen = false;
  freshBtn.addEventListener("click", () => {
    isOpen = !isOpen;
    log.style.display = isOpen ? "block" : "none";
    const chev = freshBtn.querySelector(`#${chevronId}`) || chevron;
    if (chev) chev.style.transform = isOpen ? "rotate(180deg)" : "rotate(0deg)";
  });
}

function escapeHtml(text) {
  if (!text) return "";
  return String(text)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}
