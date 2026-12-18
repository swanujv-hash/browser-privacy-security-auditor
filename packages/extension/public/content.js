/**
 * BPSA Extension – Content Script
 * Collects page metadata and reports back to the background service worker.
 * No personal data is stored. No data is sent to external servers.
 */

(function () {
  'use strict';

  // Only run once per page
  if (window.__bpsa_injected) return;
  window.__bpsa_injected = true;

  /**
   * Collect resource URLs from the DOM for privacy analysis.
   * Sanitised to only return absolute http/https URLs.
   */
  function collectResourceUrls() {
    const urls = new Set();
    const selectors = [
      'script[src]',
      'link[href]',
      'img[src]',
      'iframe[src]',
      'video[src]',
      'audio[src]',
      'source[src]',
    ];

    for (const selector of selectors) {
      document.querySelectorAll(selector).forEach((el) => {
        const attr = el.getAttribute('src') || el.getAttribute('href');
        if (attr && (attr.startsWith('http://') || attr.startsWith('https://'))) {
          urls.add(attr);
        }
      });
    }

    return Array.from(urls).slice(0, 200); // cap at 200 to avoid flooding
  }

  /**
   * Detect fingerprinting API usage on the page.
   */
  function detectFingerprintingAPIs() {
    const detected = [];
    // Check for canvas fingerprinting
    if (document.querySelector('canvas')) detected.push('canvas');
    // Check for common fingerprinting globals
    const globals = ['FingerprintJS', 'ClientJS', 'DeviceFingerprint'];
    for (const g of globals) {
      if (typeof window[g] !== 'undefined') detected.push(g);
    }
    return detected;
  }

  /**
   * Gather page-level security metadata.
   */
  function gatherPageData() {
    const isHTTPS = location.protocol === 'https:';
    const hasMixedContent = !isHTTPS && document.querySelector('img[src^="http:"], script[src^="http:"]') !== null;
    const resourceUrls = collectResourceUrls();
    const fingerprintingAPIs = detectFingerprintingAPIs();

    return {
      url: location.href,
      hostname: location.hostname,
      protocol: location.protocol,
      isHTTPS,
      hasMixedContent,
      resourceUrls,
      fingerprintingAPIs,
      timestamp: new Date().toISOString(),
    };
  }

  // Send page data to background service worker via chrome.runtime message
  try {
    const pageData = gatherPageData();
    chrome.runtime.sendMessage({ type: 'PAGE_DATA', payload: pageData }, () => {
      // Ignore errors (popup may not be open)
      void chrome.runtime.lastError;
    });
  } catch (e) {
    // Extension context may be invalidated – fail silently
  }
})();
