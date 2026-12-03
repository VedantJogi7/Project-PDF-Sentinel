/**
 * PDF MALWARE SCANNER - CLIENT SCAN ENGINE
 * Drag & Drop, Async Polling (>500KB), Animated SVG Progress Ring,
 * Dynamic Threat Breakdown & Content Disarm and Reconstruction (CDR).
 */

document.addEventListener('DOMContentLoaded', () => {
  const dropzone = document.getElementById('dropzone');
  const fileInput = document.getElementById('file-input');
  const loadingCard = document.getElementById('loading-card');
  const resultCard = document.getElementById('result-card');
  const scanErrorMessage = document.getElementById('scan-error-message');

  if (!dropzone || !fileInput) return;

  let _currentFile = null;
  let _sanitizedBlobUrl = null;

  // Click dropzone to open native file selector
  dropzone.addEventListener('click', (e) => {
    if (e.target.closest('button') || e.target.tagName === 'INPUT') return;
    fileInput.click();
  });

  // Drag and drop event handlers
  ['dragenter', 'dragover'].forEach((ev) => {
    dropzone.addEventListener(ev, (e) => {
      e.preventDefault();
      e.stopPropagation();
      dropzone.classList.add('dragover');
    });
  });

  ['dragleave', 'drop'].forEach((ev) => {
    dropzone.addEventListener(ev, (e) => {
      e.preventDefault();
      e.stopPropagation();
      dropzone.classList.remove('dragover');
    });
  });

  dropzone.addEventListener('drop', (e) => {
    const files = e.dataTransfer.files;
    if (files && files.length > 0) handleFileUpload(files[0]);
  });

  fileInput.addEventListener('change', () => {
    if (fileInput.files && fileInput.files.length > 0) handleFileUpload(fileInput.files[0]);
  });

  async function handleFileUpload(file) {
    if (!file.name.toLowerCase().endsWith('.pdf')) {
      showError('Selected file must be a PDF document (.pdf).');
      return;
    }

    _currentFile = file;
    if (_sanitizedBlobUrl) {
      URL.revokeObjectURL(_sanitizedBlobUrl);
      _sanitizedBlobUrl = null;
    }

    hideError();
    dropzone.style.display = 'none';
    resultCard.style.display = 'none';
    loadingCard.style.display = 'block';

    const loadingText = document.getElementById('loading-text');
    const loadingSubtext = document.getElementById('loading-subtext');
    loadingText.innerText = 'Calculating SHA-256 & Checking Cache...';
    loadingSubtext.innerText = `${file.name} (${(file.size / 1024).toFixed(1)} KB)`;
    animateLoadingBar();

    const formData = new FormData();
    formData.append('file', file);

    try {
      const response = await fetch('/api/scan', { method: 'POST', body: formData });
      const res = await response.json();

      if (!response.ok || !res.success) {
        throw new Error(res.error || 'Failed to scan PDF');
      }

      if (res.is_async) {
        loadingText.innerText = 'Processing Large File via Background Pool...';
        loadingSubtext.innerText = 'Analyzing deep cross-reference tables & structural streams...';
        pollTaskStatus(res.task_id);
      } else {
        renderScanResult(res.data, res.cached);
      }
    } catch (err) {
      console.error(err);
      loadingCard.style.display = 'none';
      dropzone.style.display = 'block';
      showError(err.message || 'Error occurred during scan analysis.');
    }
  }

  async function pollTaskStatus(taskId) {
    const loadingSubtext = document.getElementById('loading-subtext');
    const interval = setInterval(async () => {
      try {
        const res = await fetch(`/api/scan-status/${taskId}`);
        const data = await res.json();

        if (data.status === 'completed') {
          clearInterval(interval);
          renderScanResult(data.data, false);
        } else if (data.status === 'failed') {
          clearInterval(interval);
          loadingCard.style.display = 'none';
          dropzone.style.display = 'block';
          showError(data.error || 'Background extraction failed');
        } else {
          if (data.elapsed_seconds) {
            loadingSubtext.innerText = `Deep extraction in progress... (${data.elapsed_seconds}s)`;
          }
        }
      } catch (err) {
        clearInterval(interval);
        loadingCard.style.display = 'none';
        dropzone.style.display = 'block';
        showError('Network error while polling scan task.');
      }
    }, 1200);
  }

  let loadingBarInterval = null;
  function animateLoadingBar() {
    const bar = document.getElementById('loading-progress');
    if (!bar) return;
    let pct = 0;
    clearInterval(loadingBarInterval);
    loadingBarInterval = setInterval(() => {
      pct = Math.min(pct + Math.random() * 8, 88);
      bar.style.width = pct + '%';
    }, 300);
  }

  function renderScanResult(data, isCached) {
    const bar = document.getElementById('loading-progress');
    if (bar) bar.style.width = '100%';
    clearInterval(loadingBarInterval);

    setTimeout(() => {
      loadingCard.style.display = 'none';
      resultCard.style.display = 'block';
      resultCard.style.animation = 'fadeInUp 0.5s ease';
    }, 300);

    document.getElementById('res-filename').innerText = data.filename;
    document.getElementById('res-sha256').innerText = data.sha256;
    document.getElementById('res-filesize').innerText = `${data.file_size_kb} KB`;
    document.getElementById('res-time').innerText = `${data.inference_time_ms} ms`;

    const cacheBadge = document.getElementById('res-cache-badge');
    if (isCached) {
      cacheBadge.style.display = 'inline-block';
      cacheBadge.innerText = '⚡ CACHED';
    } else {
      cacheBadge.style.display = 'none';
    }

    const verdictEl = document.getElementById('res-verdict');
    const isMalicious = String(data.verdict).trim().toLowerCase() === 'malicious';

    if (isMalicious) {
      verdictEl.className = 'verdict-badge verdict-malicious';
      verdictEl.innerHTML = `
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
          <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
          <line x1="12" y1="9" x2="12" y2="13"/>
          <line x1="12" y1="17" x2="12.01" y2="17"/>
        </svg> MALICIOUS`;
    } else {
      verdictEl.className = 'verdict-badge verdict-safe';
      verdictEl.innerHTML = `
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
          <polyline points="9 12 11 14 15 10"/>
        </svg> BENIGN / SAFE`;
    }

    const confVal = data.confidence || 0;
    const progressRing = document.getElementById('confidence-ring');
    const ringText = document.getElementById('confidence-text');
    const circumference = 2 * Math.PI * 45;

    ringText.innerText = `${confVal.toFixed(1)}%`;
    progressRing.style.strokeDasharray = `${circumference}`;
    progressRing.style.strokeDashoffset = `${circumference}`;
    progressRing.style.stroke = isMalicious ? '#ff3860' : '#00ff88';
    progressRing.style.filter = isMalicious
      ? 'drop-shadow(0 0 8px #ff3860)'
      : 'drop-shadow(0 0 8px #00ff88)';

    setTimeout(() => {
      progressRing.style.strokeDashoffset = `${circumference - (circumference * confVal) / 100}`;
    }, 350);

    // Threat details
    const unsafeContainer = document.getElementById('unsafe-reasons-container');
    const threatsList = document.getElementById('threats-list');
    threatsList.innerHTML = '';
    const threats = data.malicious_reasons || [];

    if (threats.length > 0) {
      unsafeContainer.style.display = 'block';
      threats.forEach((threat) => {
        const item = document.createElement('div');
        item.className = 'threat-item';
        const sev = (threat.severity || 'high').toLowerCase();
        const sevClass = `sev-${sev}`;
        item.innerHTML = `
          <div class="threat-title-row">
            <span class="threat-name">${escapeHtml(threat.name || threat.title || 'Threat Detected')}</span>
            <span class="threat-severity ${sevClass}">${escapeHtml((threat.severity || 'ALERT').toUpperCase())}</span>
          </div>
          <div class="threat-detail">${escapeHtml(threat.detail || threat.description || '')}</div>
          <div class="threat-harm"><strong>Security Risk:</strong> ${escapeHtml(threat.harm || threat.risk || 'Arbitrary code execution or exploitation vector')}</div>
        `;
        threatsList.appendChild(item);
      });
    } else {
      unsafeContainer.style.display = 'none';
    }

    // 31-Feature extraction table
    renderFeaturesTable(data.feature_breakdown || {});

    // Copy SHA-256
    const copyBtn = document.getElementById('copy-hash-btn');
    if (copyBtn) {
      copyBtn.onclick = () => copyToClipboard(data.sha256, copyBtn);
    }

    // ── CDR Panel (Content Disarm & Reconstruct) ──
    const cdrPanel = document.getElementById('cdr-panel');
    if (cdrPanel) {
      if (isMalicious) {
        cdrPanel.style.display = 'block';
        resetCdrState();
        wireCdrButton(data.filename);
      } else {
        cdrPanel.style.display = 'none';
      }
    }

    // Scan another document button
    const btnScanAnother = document.getElementById('btn-scan-another');
    if (btnScanAnother) {
      btnScanAnother.onclick = () => {
        resultCard.style.display = 'none';
        dropzone.style.display = 'block';
        fileInput.value = '';
        progressRing.style.strokeDashoffset = `${circumference}`;
        resetCdrState();
        _currentFile = null;
      };
    }
  }

  // ── CDR (Content Disarm & Reconstruct) Handlers ──────────────────────

  function resetCdrState() {
    ['cdr-loading', 'cdr-result', 'cdr-success-box', 'cdr-error-box', 'cdr-audit-log'].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.style.display = 'none';
    });

    const btnSan = document.getElementById('btn-sanitize');
    if (btnSan) btnSan.disabled = false;

    if (_sanitizedBlobUrl) {
      URL.revokeObjectURL(_sanitizedBlobUrl);
      _sanitizedBlobUrl = null;
    }
  }

  function wireCdrButton(originalFilename) {
    const btn = document.getElementById('btn-sanitize');
    if (!btn) return;

    // Clone button to strip existing listeners
    const freshBtn = btn.cloneNode(true);
    btn.parentNode.replaceChild(freshBtn, btn);

    freshBtn.addEventListener('click', async () => {
      if (!_currentFile) {
        alert('File reference lost. Please re-upload your PDF.');
        return;
      }

      resetCdrState();
      document.getElementById('cdr-loading').style.display = 'block';
      freshBtn.disabled = true;

      const formData = new FormData();
      formData.append('file', _currentFile);

      try {
        // Parallel fetch: get the audit report and the clean binary concurrently
        const reportPromise = fetch('/api/sanitize-report', { method: 'POST', body: formData })
          .then((r) => (r.ok ? r.json() : null))
          .catch(() => null);

        const sanitizePromise = fetch('/api/sanitize', { method: 'POST', body: formData });

        const [reportData, sanitizeResp] = await Promise.all([reportPromise, sanitizePromise]);

        document.getElementById('cdr-loading').style.display = 'none';
        document.getElementById('cdr-result').style.display = 'block';

        if (!sanitizeResp.ok) {
          let errMsg = `Server error (${sanitizeResp.status})`;
          try {
            const ed = await sanitizeResp.json();
            errMsg = ed.error || errMsg;
          } catch (_) {}
          showCdrError(errMsg);
          freshBtn.disabled = false;
          return;
        }

        const blob = await sanitizeResp.blob();
        _sanitizedBlobUrl = URL.createObjectURL(blob);

        const base = originalFilename.replace(/\.pdf$/i, '');
        const downloadName = `${base}_sanitized.pdf`;
        const cleanSizeKb = (blob.size / 1024).toFixed(1);

        document.getElementById('cdr-success-box').style.display = 'block';

        const threatsRemovedCount = reportData?.report?.threats_removed?.length || 0;
        const actionsCount = reportData?.report?.actions?.length || 0;

        document.getElementById('cdr-summary').innerText =
          `Clean PDF: ${cleanSizeKb} KB · ${actionsCount > 0 ? actionsCount : 'All'} dangerous structural objects disarmed & removed · Content and visual formatting preserved.`;

        const dlLink = document.getElementById('cdr-download-link');
        dlLink.href = _sanitizedBlobUrl;
        dlLink.download = downloadName;

        // Auto-download clean PDF
        dlLink.click();

        // Wire audit log with real actions
        const actionsList = reportData?.report?.actions || [];
        wireAuditToggle(actionsList);

      } catch (err) {
        console.error(err);
        document.getElementById('cdr-loading').style.display = 'none';
        document.getElementById('cdr-result').style.display = 'block';
        showCdrError(err.message || 'Network error encountered during sanitization.');
        freshBtn.disabled = false;
      }
    });
  }

  function showCdrError(msg) {
    const box = document.getElementById('cdr-error-box');
    box.style.display = 'block';
    box.innerHTML = `<strong>CDR Sanitization Error:</strong> ${escapeHtml(msg)}`;
  }

  function wireAuditToggle(actionsArray) {
    const btn = document.getElementById('btn-audit-toggle');
    const log = document.getElementById('cdr-audit-log');
    const chevron = document.getElementById('audit-chevron');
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
        .join('');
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
    freshBtn.addEventListener('click', () => {
      isOpen = !isOpen;
      log.style.display = isOpen ? 'block' : 'none';
      const chev = freshBtn.querySelector('svg:last-child');
      if (chev) chev.style.transform = isOpen ? 'rotate(180deg)' : 'rotate(0deg)';
    });
  }

  // ── Feature Breakdown Table ──────────────────────────────────────────

  function renderFeaturesTable(feats) {
    const tbody = document.getElementById('features-tbody');
    tbody.innerHTML = '';

    const highRiskKeys = new Set([
      'JS', 'Javascript', 'AA', 'OpenAction', 'launch', 'EmbeddedFile',
      'JBIG2Decode', 'RichMedia', 'XFA', 'isEncrypted', 'Colors'
    ]);

    Object.keys(feats).forEach((key) => {
      const val = feats[key];
      const tr = document.createElement('tr');
      let isFlagged = false;

      if (highRiskKeys.has(key)) {
        if (typeof val === 'number' && val > 0) isFlagged = true;
        if (typeof val === 'string' && val !== '0' && val !== '-1' && val !== 'No') isFlagged = true;
      }

      tr.innerHTML = `
        <td style="font-family:var(--font-mono);font-weight:500;">${escapeHtml(key)}</td>
        <td class="${isFlagged ? 'text-danger' : ''}" style="font-family:var(--font-mono);">
          ${isFlagged ? '⚠️ ' : ''}${escapeHtml(String(val))}
        </td>`;
      tbody.appendChild(tr);
    });

    const toggleBtn = document.getElementById('toggle-breakdown-btn');
    const tableWrap = document.getElementById('breakdown-table-wrap');
    const chevron = document.getElementById('toggle-chevron');
    if (!toggleBtn || !tableWrap) return;

    let isOpen = false;
    toggleBtn.onclick = () => {
      isOpen = !isOpen;
      tableWrap.style.display = isOpen ? 'block' : 'none';
      if (chevron) chevron.style.transform = isOpen ? 'rotate(180deg)' : 'rotate(0deg)';
    };
  }

  function showError(msg) {
    scanErrorMessage.innerText = msg;
    scanErrorMessage.style.display = 'block';
  }

  function hideError() {
    scanErrorMessage.style.display = 'none';
  }

  function escapeHtml(str) {
    if (typeof str !== 'string') return String(str ?? '');
    return str
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }
});

function copyToClipboard(text, btnElement) {
  navigator.clipboard.writeText(text).then(() => {
    const orig = btnElement.innerHTML;
    btnElement.innerHTML = `✓ Copied`;
    setTimeout(() => {
      btnElement.innerHTML = orig;
    }, 2000);
  });
}
