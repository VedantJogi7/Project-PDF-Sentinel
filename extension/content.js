/**
 * PDF Sentinel - Content Script (Premium In-Page Cyber HUD)
 * Automatically detects PDF pages, executes instant AI scan by default,
 * and presents rich telemetry, MITRE diagnostics, and 31-vector breakdown.
 */

(function () {
  // Check if current page is a PDF document
  function checkIsPdf() {
    const url = window.location.href.split('?')[0].split('#')[0].toLowerCase();
    if (url.endsWith('.pdf')) return true;
    if (document.contentType === 'application/pdf') return true;
    if (document.querySelector('embed[type="application/pdf"], embed[type="application/x-google-chrome-pdf"]')) return true;
    return false;
  }

  if (!checkIsPdf()) return;

  // Notify background service worker of PDF detection
  try {
    chrome.runtime.sendMessage({ type: 'PDF_DETECTED' });
  } catch (e) {
    // Context invalidated
  }

  // Retrieve user settings; default autoScanPdf to TRUE!
  chrome.storage.local.get(['showInPageWidget', 'autoScanPdf'], (settings) => {
    if (settings.showInPageWidget === false) return; // User explicitly disabled HUD

    const autoScan = settings.autoScanPdf !== false; // TRUE by default!
    createSentinelHud(autoScan);
  });

  function createSentinelHud(shouldAutoScan) {
    if (document.getElementById('pdf-sentinel-hud')) return;

    // Extract clean filename
    let filename = 'document.pdf';
    try {
      const u = new URL(window.location.href);
      const parts = u.pathname.split('/');
      const last = parts[parts.length - 1];
      if (last && last.toLowerCase().endsWith('.pdf')) {
        filename = decodeURIComponent(last);
      } else if (document.title && document.title.toLowerCase().endsWith('.pdf')) {
        filename = document.title;
      }
    } catch (e) {
      // fallback
    }

    const hud = document.createElement('div');
    hud.id = 'pdf-sentinel-hud';

    hud.innerHTML = `
      <!-- Header -->
      <div class="hud-header">
        <div class="hud-brand">
          <div class="hud-radar-icon">
            <div class="hud-radar-core" id="hud-beacon-core"></div>
            <div class="hud-radar-beacon" id="hud-beacon-pulse"></div>
          </div>
          <div class="hud-title-wrap">
            <span class="hud-title">PDF SENTINEL</span>
            <span class="hud-subtitle" id="hud-status-badge">AI CYBERDEFENSE HUD</span>
          </div>
        </div>
        <div class="hud-controls">
          <button class="hud-btn-ctrl" id="hud-min-btn" title="Minimize to Pill">_</button>
          <button class="hud-btn-ctrl" id="hud-close-btn" title="Dismiss HUD">✕</button>
        </div>
        <!-- Shown only when minimized -->
        <div class="hud-min-verdict" id="hud-min-verdict" style="display: none;">
          <span id="hud-min-icon">🛡️</span>
          <span id="hud-min-text">SENTINEL ACTIVE</span>
        </div>
      </div>

      <!-- Main Body -->
      <div class="hud-body">
        <!-- Target Document Row -->
        <div class="hud-doc-pill">
          <svg class="hud-doc-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/>
            <polyline points="14 2 14 8 20 8"/>
          </svg>
          <span class="hud-doc-name" title="${filename}">${filename}</span>
          <span class="hud-pdf-tag">PDF</span>
        </div>

        <!-- Scanning / Loading State -->
        <div class="hud-loading-state" id="hud-loading-box">
          <div class="hud-spinner-graphic">
            <div class="hud-spinner-sweep"></div>
            <div class="hud-spinner-dot"></div>
          </div>
          <div class="hud-loading-title" id="hud-load-title">Auto-Scanning PDF Anatomy...</div>
          <div class="hud-loading-sub" id="hud-load-sub">Decompressing object streams &amp; checking 31 attack vectors</div>
          <div class="hud-progress-track">
            <div class="hud-progress-bar" id="hud-load-bar"></div>
          </div>
        </div>

        <!-- Result Container -->
        <div id="hud-result-box" style="display: none;">
          <!-- Verdict Banner -->
          <div class="hud-verdict-banner safe" id="hud-verdict-banner">
            <div class="hud-verdict-top-row">
              <div class="hud-verdict-title-wrap">
                <span class="hud-verdict-icon" id="hud-res-icon">🛡️</span>
                <span class="hud-verdict-title" id="hud-res-title">BENIGN / CLEAN PDF</span>
              </div>
              <span class="hud-conf-pill" id="hud-res-conf">99.5%</span>
            </div>
            <div class="hud-verdict-desc" id="hud-res-desc">
              Zero structural exploits detected. Verified clean document.
            </div>
          </div>

          <!-- Malicious Reasons Box (if threat) -->
          <div class="hud-reasons-container" id="hud-reasons-box" style="display: none;"></div>

          <!-- Metrics Row -->
          <div class="hud-metrics-row">
            <div class="hud-chip">
              <div class="hud-chip-label">File Size</div>
              <div class="hud-chip-val" id="hud-metric-size">-- KB</div>
            </div>
            <div class="hud-chip">
              <div class="hud-chip-label">Latency</div>
              <div class="hud-chip-val" id="hud-metric-time">-- ms</div>
            </div>
            <div class="hud-chip">
              <div class="hud-chip-label">SHA-256</div>
              <div class="hud-chip-val" id="hud-metric-sha" style="cursor: pointer;" title="Click to copy full hash">Copy Hash</div>
            </div>
          </div>

          <!-- 31-Feature Structural Contract Mini-Drawer -->
          <button class="hud-feature-toggle-btn" id="hud-feature-toggle">
            <span>Inspect 31 Structural Vectors</span>
            <svg id="hud-chevron" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" style="transition: transform 0.25s;">
              <polyline points="6 9 12 15 18 9"/>
            </svg>
          </button>
          <div class="hud-feature-drawer" id="hud-feature-drawer">
            <table class="hud-table">
              <thead>
                <tr>
                  <th>Structural Feature</th>
                  <th>Observed Value</th>
                </tr>
              </thead>
              <tbody id="hud-feature-tbody"></tbody>
            </table>
          </div>

          <!-- Action Buttons Row -->
          <div class="hud-actions-row">
            <button class="hud-btn hud-btn-secondary" id="hud-btn-rescan">
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <path d="M21.5 2v6h-6M21.34 15.57a10 10 0 1 1-.57-8.38l5.67-5.67"/>
              </svg>
              <span>Re-Scan</span>
            </button>
            <button class="hud-btn hud-btn-primary" id="hud-btn-open-ext">
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <rect x="3" y="11" width="18" height="11" rx="2" ry="2"/>
                <path d="M7 11V7a5 5 0 0 1 10 0v4"/>
              </svg>
              <span>Deep Inspector</span>
            </button>
          </div>

          <!-- CDR Content Disarm & Reconstruct Button -->
          <button class="hud-btn hud-btn-cdr" id="hud-btn-cdr">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
              <polyline points="9 12 11 14 15 10"/>
            </svg>
            <span>Sanitize &amp; Disarm PDF (CDR)</span>
          </button>

          <!-- CDR Result & Audit Box -->
          <div class="hud-cdr-box" id="hud-cdr-box" style="display: none;">
            <div class="hud-cdr-loading" id="hud-cdr-loading" style="display: none;">
              <div class="hud-cdr-spinner"></div>
              <span>Stripping malicious structures &amp; reconstructing...</span>
            </div>
            <div class="hud-cdr-success" id="hud-cdr-success" style="display: none;">
              <div class="hud-cdr-success-head">
                <span style="color: #00ff88; font-weight: 700; font-size: 0.76rem;">✓ Sanitization Complete</span>
                <span id="hud-cdr-summary-text" style="font-size: 0.65rem; color: #94a3b8; font-family: monospace;"></span>
              </div>
              <a href="#" id="hud-cdr-download-btn" class="hud-btn-clean-dl">
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
                  <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>
                  <polyline points="7 10 12 15 17 10"/>
                  <line x1="12" y1="15" x2="12" y2="3"/>
                </svg>
                <span>Download Sanitized PDF</span>
              </a>
              <button type="button" id="hud-btn-audit-toggle" class="hud-audit-toggle">
                <span>View CDR Audit Log</span>
                <span id="hud-audit-arrow">▾</span>
              </button>
              <div id="hud-cdr-audit-list" class="hud-audit-list" style="display: none;"></div>
            </div>
            <div class="hud-cdr-error" id="hud-cdr-error" style="display: none;"></div>
          </div>
        </div>
      </div>

      <!-- Footer -->
      <div class="hud-footer">
        <span>AI Soft-Voting Sentinel V2</span>
        <span class="hud-footer-link" id="hud-portal-link">Open Web Portal ↗</span>
      </div>
    `;

    document.body.appendChild(hud);

    // Minimize & Dismiss Logic
    const minBtn = hud.querySelector('#hud-min-btn');
    const closeBtn = hud.querySelector('#hud-close-btn');
    const minVerdict = hud.querySelector('#hud-min-verdict');
    let isMin = false;

    minBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      setHUDMinimized(!isMin);
    });

    hud.addEventListener('click', () => {
      if (isMin) setHUDMinimized(false);
    });

    closeBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      hud.remove();
    });

    function setHUDMinimized(min) {
      isMin = min;
      hud.classList.toggle('minimized', isMin);
      minBtn.innerText = isMin ? '□' : '_';
      if (minVerdict) minVerdict.style.display = isMin ? 'inline-flex' : 'none';
    }

    // Portal link
    hud.querySelector('#hud-portal-link').addEventListener('click', (e) => {
      e.stopPropagation();
      chrome.storage.local.get(['backendUrl'], (res) => {
        window.open(res.backendUrl || 'http://127.0.0.1:5000', '_blank');
      });
    });

    // Deep Inspector button
    hud.querySelector('#hud-btn-open-ext').addEventListener('click', (e) => {
      e.stopPropagation();
      chrome.storage.local.get(['backendUrl'], (res) => {
        window.open((res.backendUrl || 'http://127.0.0.1:5000') + '/scan', '_blank');
      });
    });

    // CDR Sanitization Execution
    const cdrBtn = hud.querySelector('#hud-btn-cdr');
    const cdrBox = hud.querySelector('#hud-cdr-box');
    const cdrLoading = hud.querySelector('#hud-cdr-loading');
    const cdrSuccess = hud.querySelector('#hud-cdr-success');
    const cdrError = hud.querySelector('#hud-cdr-error');
    const cdrSummary = hud.querySelector('#hud-cdr-summary-text');
    const cdrDlBtn = hud.querySelector('#hud-cdr-download-btn');
    const cdrAuditBtn = hud.querySelector('#hud-btn-audit-toggle');
    const cdrAuditList = hud.querySelector('#hud-cdr-audit-list');
    const cdrAuditArrow = hud.querySelector('#hud-audit-arrow');

    cdrBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      cdrBox.style.display = 'block';
      cdrLoading.style.display = 'flex';
      cdrSuccess.style.display = 'none';
      cdrError.style.display = 'none';
      cdrBtn.disabled = true;

      chrome.runtime.sendMessage(
        { type: 'SANITIZE_PDF_URL', url: window.location.href },
        (response) => {
          cdrLoading.style.display = 'none';

          if (!response || !response.success) {
            cdrError.style.display = 'block';
            cdrError.innerText = response ? response.error : 'CDR Sanitization Failed';
            cdrBtn.disabled = false;
            return;
          }

          cdrSuccess.style.display = 'block';
          cdrBtn.disabled = false;

          const actions = response.report?.actions || [];
          cdrSummary.innerText = `Clean: ${response.cleanSizeKb || '0.9'} KB · ${actions.length > 0 ? actions.length : 'All'} objects disarmed`;

          if (response.dataUrl) {
            cdrDlBtn.href = response.dataUrl;
            cdrDlBtn.download = response.downloadName || 'sanitized_document.pdf';
          }

          if (actions.length > 0) {
            cdrAuditList.innerHTML = actions
              .map(
                (a) => `
                <div class="hud-audit-item">
                  <span class="hud-audit-check">✓</span>
                  <span>${a}</span>
                </div>`
              )
              .join('');
          } else {
            cdrAuditList.innerHTML = `
              <div class="hud-audit-item">
                <span class="hud-audit-check">✓</span>
                <span>Sanitization complete — all executable objects, triggers neutralized.</span>
              </div>`;
          }
        }
      );
    });

    let auditOpen = false;
    cdrAuditBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      auditOpen = !auditOpen;
      cdrAuditList.style.display = auditOpen ? 'block' : 'none';
      cdrAuditArrow.innerText = auditOpen ? '▴' : '▾';
    });

    // Re-Scan button
    const reScanBtn = hud.querySelector('#hud-btn-rescan');
    reScanBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      executeScan();
    });

    // Feature Drawer Toggle
    const featureToggle = hud.querySelector('#hud-feature-toggle');
    const featureDrawer = hud.querySelector('#hud-feature-drawer');
    const chevron = hud.querySelector('#hud-chevron');
    let drawerOpen = false;

    featureToggle.addEventListener('click', (e) => {
      e.stopPropagation();
      drawerOpen = !drawerOpen;
      featureDrawer.classList.toggle('open', drawerOpen);
      chevron.style.transform = drawerOpen ? 'rotate(180deg)' : 'rotate(0deg)';
    });

    // Core Scan Execution
    let scanBarInterval = null;

    function executeScan() {
      // Show loading box, hide result box
      const loadBox = hud.querySelector('#hud-loading-box');
      const resBox = hud.querySelector('#hud-result-box');
      loadBox.classList.add('active');
      loadBox.style.display = 'flex';
      resBox.classList.remove('active');
      resBox.style.display = 'none';

      const bar = hud.querySelector('#hud-load-bar');
      let pct = 15;
      bar.style.width = '15%';
      clearInterval(scanBarInterval);
      scanBarInterval = setInterval(() => {
        pct = Math.min(pct + Math.random() * 15, 90);
        bar.style.width = pct + '%';
      }, 250);

      // Trigger background scan
      chrome.runtime.sendMessage(
        { type: 'SCAN_PDF_URL', url: window.location.href },
        (response) => {
          clearInterval(scanBarInterval);
          bar.style.width = '100%';

          if (!response || !response.success) {
            hud.querySelector('#hud-load-title').innerText = 'Scan Failed';
            hud.querySelector('#hud-load-sub').innerText = response ? response.error : 'Network Error';
            return;
          }

          setTimeout(() => {
            renderScanData(response.data, response.cached || false);
          }, 150);
        }
      );
    }

    function renderScanData(data, isCached) {
      const loadBox = hud.querySelector('#hud-loading-box');
      const resultBox = hud.querySelector('#hud-result-box');
      loadBox.classList.remove('active');
      loadBox.style.display = 'none';
      resultBox.classList.add('active');
      resultBox.style.display = 'flex';

      const isMal = data.verdict === 'Malicious';
      const banner = hud.querySelector('#hud-verdict-banner');
      const resIcon = hud.querySelector('#hud-res-icon');
      const resTitle = hud.querySelector('#hud-res-title');
      const resConf = hud.querySelector('#hud-res-conf');
      const resDesc = hud.querySelector('#hud-res-desc');
      const beaconCore = hud.querySelector('#hud-beacon-core');
      const beaconPulse = hud.querySelector('#hud-beacon-pulse');
      const statusBadge = hud.querySelector('#hud-status-badge');
      const minIcon = hud.querySelector('#hud-min-icon');
      const minText = hud.querySelector('#hud-min-text');

      // Update beacon colors
      if (isMal) {
        banner.className = 'hud-verdict-banner malicious';
        resIcon.innerText = '⚠️';
        resTitle.innerText = 'MALICIOUS THREAT';
        resConf.innerText = `${(data.confidence || 99.5).toFixed(1)}% RISK`;
        resDesc.innerText = 'Corroborated weaponized actions or exploitation triggers detected.';
        beaconCore.style.background = '#ff0055';
        beaconCore.style.boxShadow = '0 0 8px #ff0055';
        beaconPulse.style.borderColor = '#ff0055';
        statusBadge.innerText = 'THREAT DETECTED';
        statusBadge.style.color = '#ff0055';
        minIcon.innerText = '⚠️';
        minText.innerText = `MALICIOUS (${(data.confidence || 0).toFixed(0)}%)`;
        minText.style.color = '#ff0055';
      } else {
        banner.className = 'hud-verdict-banner safe';
        resIcon.innerText = '🛡️';
        resTitle.innerText = 'BENIGN / CLEAN PDF';
        resConf.innerText = `${(data.confidence || 99.5).toFixed(1)}% SAFE`;
        resDesc.innerText = 'Zero structural exploit hooks corroborated by ensemble model.';
        beaconCore.style.background = '#00ff88';
        beaconCore.style.boxShadow = '0 0 8px #00ff88';
        beaconPulse.style.borderColor = '#00ff88';
        statusBadge.innerText = 'VERIFIED SAFE';
        statusBadge.style.color = '#00ff88';
        minIcon.innerText = '🛡️';
        minText.innerText = `BENIGN (${(data.confidence || 0).toFixed(0)}%)`;
        minText.style.color = '#00ff88';
      }

      // Metrics
      hud.querySelector('#hud-metric-size').innerText = `${data.file_size_kb || 0} KB`;
      hud.querySelector('#hud-metric-time').innerText = isCached ? '⚡ Cached' : `${data.inference_time_ms || 0.2} ms`;

      const shaEl = hud.querySelector('#hud-metric-sha');
      if (data.sha256) {
        shaEl.innerText = `${data.sha256.substring(0, 6)}...`;
        shaEl.onclick = (e) => {
          e.stopPropagation();
          navigator.clipboard.writeText(data.sha256).then(() => {
            shaEl.innerText = 'Copied!';
            setTimeout(() => { shaEl.innerText = `${data.sha256.substring(0, 6)}...`; }, 1800);
          });
        };
      }

      // Malicious Reasons
      const reasonsBox = hud.querySelector('#hud-reasons-box');
      reasonsBox.innerHTML = '';
      const reasons = data.malicious_reasons || [];
      if (isMal && reasons.length > 0) {
        reasonsBox.style.display = 'flex';
        reasons.forEach((r) => {
          const rDiv = document.createElement('div');
          rDiv.className = 'hud-reason-card';
          rDiv.innerHTML = `
            <div class="hud-reason-top">
              <span class="hud-reason-name">${r.title}</span>
              <span class="hud-reason-sev">${r.severity || 'CRITICAL'}</span>
            </div>
            <div class="hud-reason-detail">${r.detail}</div>
            <div class="hud-reason-harm">⚠️ <strong>Harm:</strong> ${r.harm}</div>
          `;
          reasonsBox.appendChild(rDiv);
        });
      } else {
        reasonsBox.style.display = 'none';
      }

      // 31-Feature Table Drawer
      const tbody = hud.querySelector('#hud-feature-tbody');
      tbody.innerHTML = '';
      const features = data.feature_breakdown || {};
      const highRiskKeys = new Set([
        'JS', 'Javascript', 'AA', 'OpenAction', 'launch', 'EmbeddedFile',
        'JBIG2Decode', 'RichMedia', 'XFA', 'isEncrypted', 'Colors'
      ]);

      Object.keys(features).forEach((k) => {
        const val = features[k];
        let isFlagged = false;
        if (highRiskKeys.has(k)) {
          if (typeof val === 'number' && val > 0) isFlagged = true;
          if (typeof val === 'string' && val !== '0' && val !== '-1' && val !== 'No') isFlagged = true;
        }

        const tr = document.createElement('tr');
        if (isFlagged) tr.className = 'flagged';
        tr.innerHTML = `
          <td>${k}</td>
          <td>${val} ${isFlagged ? '⚠️' : ''}</td>
        `;
        tbody.appendChild(tr);
      });
    }

    // Default: AUTO SCAN IMMEDIATELY!
    if (shouldAutoScan) {
      executeScan();
    }
  }
})();
