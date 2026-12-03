/**
 * PDF Sentinel - Background Service Worker (Manifest V3)
 * Monitors browser tabs for PDF documents, manages badges, and relays scan requests.
 */

const DEFAULT_BACKEND_URL = "http://127.0.0.1:5000";

// Cache of scan results keyed by tabId or PDF URL
const scanCache = {};

// Helper: check if a URL points to a PDF
function isPdfUrl(url) {
  if (!url) return false;
  const cleanUrl = url.split("?")[0].split("#")[0].toLowerCase();
  return cleanUrl.endsWith(".pdf");
}

// Helper: retrieve backend base URL from storage
async function getBackendUrl() {
  return new Promise((resolve) => {
    chrome.storage.local.get(["backendUrl"], (res) => {
      resolve(res.backendUrl || DEFAULT_BACKEND_URL);
    });
  });
}

// Update extension icon badge based on PDF status
function updateBadge(tabId, status) {
  if (status === "detected") {
    chrome.action.setBadgeText({ tabId, text: "PDF" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#00f0ff" });
  } else if (status === "safe") {
    chrome.action.setBadgeText({ tabId, text: "SAFE" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#00ff88" });
  } else if (status === "malicious") {
    chrome.action.setBadgeText({ tabId, text: "MAL" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#ff0055" });
  } else if (status === "scanning") {
    chrome.action.setBadgeText({ tabId, text: "SCAN" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#7928ca" });
  } else {
    chrome.action.setBadgeText({ tabId, text: "" });
  }
}

// Listen for tab navigation / updates
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab.url) {
    if (isPdfUrl(tab.url)) {
      updateBadge(tabId, "detected");
    } else {
      updateBadge(tabId, null);
    }
  }
});

chrome.tabs.onActivated.addListener(async (activeInfo) => {
  chrome.tabs.get(activeInfo.tabId, (tab) => {
    if (tab && tab.url && isPdfUrl(tab.url)) {
      if (scanCache[tab.url]) {
        updateBadge(activeInfo.tabId, scanCache[tab.url].verdict === "Malicious" ? "malicious" : "safe");
      } else {
        updateBadge(activeInfo.tabId, "detected");
      }
    }
  });
});

// Message listener for popup and content script requests
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.type === "PDF_DETECTED") {
    const tabId = sender.tab ? sender.tab.id : request.tabId;
    if (tabId) {
      updateBadge(tabId, "detected");
    }
    sendResponse({ success: true });
    return true;
  }

  if (request.type === "GET_ACTIVE_TAB_INFO") {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (!tabs || tabs.length === 0) {
        sendResponse({ isPdf: false, url: "", title: "", cachedResult: null });
        return;
      }
      const activeTab = tabs[0];
      const isPdf = isPdfUrl(activeTab.url);
      const cachedResult = scanCache[activeTab.url] || null;
      sendResponse({
        tabId: activeTab.id,
        isPdf,
        url: activeTab.url,
        title: activeTab.title || "",
        cachedResult,
      });
    });
    return true;
  }

  if (request.type === "SCAN_PDF_URL") {
    const pdfUrl = request.url;
    const tabId = request.tabId || (sender.tab ? sender.tab.id : null);
    if (tabId) updateBadge(tabId, "scanning");

    (async () => {
      try {
        const backendUrl = await getBackendUrl();
        let pdfBlob;

        // Fetch PDF binary content
        const response = await fetch(pdfUrl);
        if (!response.ok) {
          throw new Error(`Failed to download PDF (${response.status} ${response.statusText})`);
        }
        pdfBlob = await response.blob();

        // Extract filename from URL
        let filename = "downloaded_document.pdf";
        try {
          const parsed = new URL(pdfUrl);
          const parts = parsed.pathname.split("/");
          const lastPart = parts[parts.length - 1];
          if (lastPart && lastPart.toLowerCase().endsWith(".pdf")) {
            filename = decodeURIComponent(lastPart);
          }
        } catch (e) {
          // fallback
        }

        // Build FormData
        const formData = new FormData();
        formData.append("file", pdfBlob, filename);

        // Upload to backend /api/scan
        const scanRes = await fetch(`${backendUrl}/api/scan`, {
          method: "POST",
          body: formData,
        });

        const scanJson = await scanRes.json();
        if (!scanRes.ok || !scanJson.success) {
          throw new Error(scanJson.error || "Backend scan failed");
        }

        let finalResult = null;
        if (scanJson.is_async) {
          // Poll background task
          finalResult = await pollTask(backendUrl, scanJson.task_id);
        } else {
          finalResult = scanJson.data;
        }

        // Cache result
        scanCache[pdfUrl] = finalResult;
        if (tabId) {
          updateBadge(tabId, finalResult.verdict === "Malicious" ? "malicious" : "safe");
        }

        sendResponse({ success: true, data: finalResult, cached: scanJson.cached || false });
      } catch (err) {
        if (tabId) updateBadge(tabId, "detected");
        sendResponse({ success: false, error: err.message });
      }
    })();

    return true; // Keep channel open for async response
  }

  if (request.type === "SANITIZE_PDF_URL") {
    const pdfUrl = request.url;
    (async () => {
      try {
        const backendUrl = await getBackendUrl();
        const response = await fetch(pdfUrl);
        if (!response.ok) {
          throw new Error(`Failed to download PDF (${response.status} ${response.statusText})`);
        }
        const pdfBlob = await response.blob();

        let filename = "document.pdf";
        try {
          const parsed = new URL(pdfUrl);
          const parts = parsed.pathname.split("/");
          const lastPart = parts[parts.length - 1];
          if (lastPart && lastPart.toLowerCase().endsWith(".pdf")) {
            filename = decodeURIComponent(lastPart);
          }
        } catch (e) {}

        const formData = new FormData();
        formData.append("file", pdfBlob, filename);

        // Fetch sanitize report and sanitized file in parallel
        const reportPromise = fetch(`${backendUrl}/api/sanitize-report`, {
          method: "POST",
          body: formData,
        })
          .then((r) => (r.ok ? r.json() : null))
          .catch(() => null);

        const sanitizePromise = fetch(`${backendUrl}/api/sanitize`, {
          method: "POST",
          body: formData,
        });

        const [reportData, sanitizeResp] = await Promise.all([reportPromise, sanitizePromise]);

        if (!sanitizeResp.ok) {
          let errMsg = `Server error (${sanitizeResp.status})`;
          try {
            const ed = await sanitizeResp.json();
            errMsg = ed.error || errMsg;
          } catch (_) {}
          throw new Error(errMsg);
        }

        const cleanBlob = await sanitizeResp.blob();
        const buffer = await cleanBlob.arrayBuffer();
        const dataUrl = arrayBufferToDataUrl(buffer, "application/pdf");

        const base = filename.replace(/\.pdf$/i, "");
        const downloadName = `${base}_sanitized.pdf`;

        // Trigger Chrome download directly
        if (chrome.downloads && chrome.downloads.download) {
          chrome.downloads.download({
            url: dataUrl,
            filename: downloadName,
            saveAs: false,
          });
        }

        sendResponse({
          success: true,
          report: reportData?.report || null,
          cleanSizeKb: (cleanBlob.size / 1024).toFixed(1),
          downloadName,
          dataUrl,
        });
      } catch (err) {
        sendResponse({ success: false, error: err.message });
      }
    })();

    return true; // Keep channel open for async response
  }

  if (request.type === "DOWNLOAD_FILE") {
    const { url, filename, saveAs } = request;
    if (chrome.downloads && chrome.downloads.download) {
      chrome.downloads.download(
        {
          url,
          filename: filename || "sanitized_document.pdf",
          saveAs: !!saveAs,
        },
        (downloadId) => {
          sendResponse({ success: true, downloadId });
        }
      );
    } else {
      sendResponse({ success: false, error: "Downloads API not available" });
    }
    return true;
  }
});

// Helper: convert ArrayBuffer to Data URL in chunks
function arrayBufferToDataUrl(buffer, mimeType = "application/pdf") {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  const chunkSize = 8192;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode.apply(null, chunk);
  }
  return `data:${mimeType};base64,${btoa(binary)}`;
}

// Helper for polling async scan tasks (>500KB)
async function pollTask(backendUrl, taskId) {
  return new Promise((resolve, reject) => {
    const startTime = Date.now();
    const interval = setInterval(async () => {
      try {
        if (Date.now() - startTime > 120000) {
          clearInterval(interval);
          reject(new Error("Scan timed out after 120 seconds."));
          return;
        }
        const res = await fetch(`${backendUrl}/api/scan-status/${taskId}`);
        const data = await res.json();
        if (data.status === "completed") {
          clearInterval(interval);
          resolve(data.data);
        } else if (data.status === "failed") {
          clearInterval(interval);
          reject(new Error(data.error || "Deep parsing failed"));
        }
      } catch (e) {
        clearInterval(interval);
        reject(e);
      }
    }, 1500);
  });
}
