/**
 * BPSA Extension – Background Service Worker (Manifest V3)
 *
 * Responsibilities:
 *  1. Intercept response headers for the active tab.
 *  2. Store analysis results in chrome.storage.session (tab-scoped, not persisted).
 *  3. Respond to popup requests.
 *
 * Security:
 *  - No external network calls are made from the background worker.
 *  - All analysis is performed locally using the bundled core engine.
 *  - No browsing history or personal data is transmitted anywhere.
 */

'use strict';

// In-memory cache: tabId → { headers, pageData, result }
const tabCache = new Map();

// ─── Header capture ───────────────────────────────────────────────────────────

chrome.webRequest.onHeadersReceived.addListener(
  (details) => {
    if (details.tabId < 0) return;

    const headers = {};
    for (const h of (details.responseHeaders || [])) {
      headers[h.name.toLowerCase()] = h.value;
    }

    const existing = tabCache.get(details.tabId) || {};
    // Only capture main_frame headers
    if (details.type === 'main_frame') {
      tabCache.set(details.tabId, { ...existing, headers, url: details.url });
    }
  },
  { urls: ['<all_urls>'] },
  ['responseHeaders']
);

// ─── Tab navigation cleanup ───────────────────────────────────────────────────

chrome.tabs.onRemoved.addListener((tabId) => {
  tabCache.delete(tabId);
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === 'loading') {
    tabCache.delete(tabId);
  }
});

// ─── Message handler ──────────────────────────────────────────────────────────

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'PAGE_DATA' && sender.tab) {
    const tabId = sender.tab.id;
    const existing = tabCache.get(tabId) || {};
    tabCache.set(tabId, { ...existing, pageData: message.payload });
    sendResponse({ ok: true });
    return false;
  }

  if (message.type === 'GET_AUDIT') {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const tab = tabs[0];
      if (!tab || !tab.id) {
        sendResponse({ error: 'No active tab' });
        return;
      }

      const cached = tabCache.get(tab.id);
      if (!cached) {
        sendResponse({ error: 'No data yet. Try reloading the page.' });
        return;
      }

      // Run local analysis using the bundled engine functions
      const result = runLocalAudit(cached.url || tab.url || '', cached.headers || {}, cached.pageData || null);
      sendResponse({ result });
    });
    return true; // keep message channel open for async response
  }

  if (message.type === 'GET_HISTORY') {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const tab = tabs[0];
      if (!tab?.id) { sendResponse([]); return; }
      chrome.storage.local.get([`history_${tab.id}`], (data) => {
        sendResponse(data[`history_${tab.id}`] || []);
      });
    });
    return true;
  }
});

// ─── Local analysis (mirrors core engine logic, bundled inline) ───────────────

const REQUIRED_HEADERS = [
  'strict-transport-security',
  'x-content-type-options',
  'x-frame-options',
  'referrer-policy',
  'permissions-policy',
  'content-security-policy',
  'cross-origin-opener-policy',
  'cross-origin-resource-policy',
];

const KNOWN_TRACKERS = [
  'google-analytics.com', 'googletagmanager.com', 'doubleclick.net',
  'facebook.com', 'connect.facebook.net', 'hotjar.com', 'mixpanel.com',
  'fullstory.com', 'heap.io', 'criteo.com', 'optimizely.com',
];

const SEVERITY_DEDUCTIONS = { critical: 25, high: 15, medium: 8, low: 3, info: 0 };

function runLocalAudit(url, headers, pageData) {
  const findings = [];
  const isHTTPS = url.startsWith('https://');

  // TLS
  if (!isHTTPS) {
    findings.push({ severity: 'critical', category: 'tls', title: 'Site does not use HTTPS', description: 'All traffic is unencrypted.', recommendation: 'Enable HTTPS.' });
  }

  // Headers
  for (const h of REQUIRED_HEADERS) {
    if (!headers[h]) {
      findings.push({
        severity: h === 'content-security-policy' || h === 'strict-transport-security' ? 'high' : 'medium',
        category: 'headers',
        title: `Missing: ${h}`,
        description: `The ${h} header is not present.`,
        recommendation: `Add the ${h} header.`,
      });
    }
  }

  // Info-disclosure
  ['server', 'x-powered-by', 'x-aspnet-version'].forEach((h) => {
    if (headers[h]) {
      findings.push({ severity: 'low', category: 'headers', title: `Info disclosure: ${h}`, description: `Reveals server details.`, recommendation: `Remove the ${h} header.` });
    }
  });

  // CSP
  const csp = headers['content-security-policy'] || '';
  if (csp.includes("'unsafe-inline'")) {
    findings.push({ severity: 'medium', category: 'csp', title: "CSP uses 'unsafe-inline'", description: 'Weakens XSS protection.', recommendation: 'Remove unsafe-inline and use nonces.' });
  }
  if (csp.includes("'unsafe-eval'")) {
    findings.push({ severity: 'high', category: 'csp', title: "CSP uses 'unsafe-eval'", description: 'Allows arbitrary code execution.', recommendation: 'Remove unsafe-eval.' });
  }

  // Trackers from page data
  if (pageData?.resourceUrls) {
    const foundTrackers = new Set();
    for (const rUrl of pageData.resourceUrls) {
      let hostname;
      try { hostname = new URL(rUrl).hostname.toLowerCase(); } catch { continue; }
      for (const t of KNOWN_TRACKERS) {
        if (hostname.endsWith(t) && !foundTrackers.has(t)) {
          foundTrackers.add(t);
          findings.push({ severity: 'medium', category: 'tracker', title: `Tracker: ${t}`, description: `Page loads resources from ${t}.`, recommendation: 'Review necessity of this tracker.' });
        }
      }
    }
  }

  // Score
  let score = 100;
  for (const f of findings) score -= (SEVERITY_DEDUCTIONS[f.severity] || 0);
  score = Math.max(0, Math.min(100, score));

  const grade =
    score >= 95 ? 'A+' :
    score >= 80 ? 'A' :
    score >= 65 ? 'B' :
    score >= 50 ? 'C' :
    score >= 35 ? 'D' : 'F';

  return {
    target: { url, timestamp: new Date().toISOString() },
    score,
    grade,
    findings,
    tls: { protocol: isHTTPS ? 'HTTPS' : 'HTTP', selfSigned: false },
    headers: {
      present: REQUIRED_HEADERS.filter((h) => headers[h]),
      missing: REQUIRED_HEADERS.filter((h) => !headers[h]),
    },
  };
}
