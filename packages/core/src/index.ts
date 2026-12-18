/**
 * Core Audit Engine – Main entry point.
 * Orchestrates all auditors and returns a unified AuditResult.
 *
 * Security note: URL is validated against SSRF rules before any network request is made.
 */

import { validateAuditUrl, SSRFError } from './urlValidator.js';
import { analyseHeaders } from './headerAuditor.js';
import { analyseCSP } from './cspAuditor.js';
import { analyseCookies } from './cookieAuditor.js';
import { analysePrivacy } from './privacyAuditor.js';
import { calculateScore, scoreToGrade } from './scoreCalculator.js';
import type { AuditOptions, AuditResult, AuditFinding, TLSInfo } from './types.js';

const DEFAULT_OPTIONS: Required<AuditOptions> = {
  checkTLS: true,
  checkHeaders: true,
  checkCookies: true,
  checkCSP: true,
  checkPrivacy: true,
  timeout: 15000,
  followRedirects: true,
  userAgent: 'Mozilla/5.0 (compatible; BPSA-Auditor/1.0; +https://github.com/browser-privacy-security-auditor)',
};

// Detect browser environment – browsers can't make cross-origin requests
// directly, so we route through the local proxy server (port 3001).
const IS_BROWSER = typeof window !== 'undefined';
const PROXY_BASE = 'http://127.0.0.1:3001';

interface ProxyResponse {
  url: string;
  statusCode: number;
  headers: Record<string, string>;
  body: string;
  error?: string;
}

async function fetchViaProxy(targetUrl: string, timeoutMs: number): Promise<ProxyResponse> {
  const proxyUrl = `${PROXY_BASE}/audit?url=${encodeURIComponent(targetUrl)}`;
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(proxyUrl, { signal: controller.signal });
    const json = await res.json() as ProxyResponse;
    if (!res.ok || json.error) {
      throw new Error(json.error ?? `Proxy returned ${res.status}`);
    }
    return json;
  } finally {
    clearTimeout(id);
  }
}

async function fetchWithTimeout(url: string, options: RequestInit, timeoutMs: number): Promise<Response> {
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, { ...options, signal: controller.signal });
    return response;
  } finally {
    clearTimeout(id);
  }
}

function extractTLSInfo(url: URL, headersMap: Record<string, string>): TLSInfo | undefined {
  if (url.protocol !== 'https:') return undefined;
  return {
    protocol: 'HTTPS',
    cipherSuite: 'N/A',
    validFrom: 'N/A',
    validTo: 'N/A',
    issuer: headersMap['x-ssl-issuer'] ?? 'N/A',
    subject: url.hostname,
    daysUntilExpiry: -1,
    selfSigned: false,
  };
}

function extractTLSFindings(url: URL): AuditFinding[] {
  const findings: AuditFinding[] = [];
  if (url.protocol !== 'https:') {
    findings.push({
      id: 'tls-no-https',
      category: 'tls',
      severity: 'critical',
      title: 'Site does not use HTTPS',
      description: 'The site is served over plain HTTP, exposing all data in transit.',
      recommendation: 'Configure TLS/HTTPS on your server and redirect all HTTP traffic to HTTPS.',
      reference: 'https://letsencrypt.org/',
    });
  }
  return findings;
}

export async function runAudit(
  rawUrl: string,
  options: AuditOptions = {}
): Promise<AuditResult> {
  const opts: Required<AuditOptions> = { ...DEFAULT_OPTIONS, ...options };
  const start = Date.now();
  const timestamp = new Date().toISOString();
  const allFindings: AuditFinding[] = [];

  // 1. Validate URL (SSRF protection)
  let parsedUrl: URL;
  try {
    parsedUrl = validateAuditUrl(rawUrl);
  } catch (err) {
    return {
      target: { url: rawUrl, timestamp },
      score: 0,
      grade: 'F',
      findings: [{
        id: 'invalid-url',
        category: 'privacy',
        severity: 'critical',
        title: 'Invalid or blocked URL',
        description: err instanceof SSRFError ? err.message : String(err),
        recommendation: 'Provide a valid, public HTTP/HTTPS URL.',
      }],
      durationMs: Date.now() - start,
      error: err instanceof Error ? err.message : String(err),
    };
  }

  // 2. Fetch the target
  // In browser: route through local proxy to avoid CORS restrictions.
  // In Node.js (CLI): fetch directly.
  let headers: Record<string, string> = {};
  let bodyText = '';

  if (IS_BROWSER) {
    // ── Browser path: use proxy server on port 3001 ──
    let proxyResult: ProxyResponse;
    try {
      proxyResult = await fetchViaProxy(parsedUrl.href, opts.timeout);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const isCorsOrNetwork = msg.includes('fetch') || msg.includes('NetworkError') || msg.includes('Failed');
      return {
        target: { url: parsedUrl.href, timestamp },
        score: 0,
        grade: 'F',
        findings: [{
          id: 'fetch-error',
          category: 'privacy',
          severity: 'critical',
          title: 'Could not reach proxy server',
          description: isCorsOrNetwork
            ? 'The proxy server (port 3001) is not running. Start it with: node packages/webapp/server/proxy.mjs'
            : msg,
          recommendation: 'Make sure the proxy server is running on port 3001.',
        }],
        durationMs: Date.now() - start,
        error: msg,
      };
    }
    headers = proxyResult.headers;
    bodyText = proxyResult.body ?? '';
  } else {
    // ── Node.js path: fetch directly ──
    let response: Response;
    try {
      response = await fetchWithTimeout(
        parsedUrl.href,
        {
          headers: { 'User-Agent': opts.userAgent },
          redirect: opts.followRedirects ? 'follow' : 'manual',
        },
        opts.timeout
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        target: { url: parsedUrl.href, timestamp },
        score: 0,
        grade: 'F',
        findings: [{
          id: 'fetch-error',
          category: 'privacy',
          severity: 'critical',
          title: 'Could not reach target URL',
          description: msg,
          recommendation: 'Verify the URL is accessible and try again.',
        }],
        durationMs: Date.now() - start,
        error: msg,
      };
    }
    response.headers.forEach((value, key) => {
      headers[key.toLowerCase()] = value;
    });
    try { bodyText = await response.text(); } catch { /* non-fatal */ }
  }

  // 3. TLS check
  if (opts.checkTLS) {
    const tlsFindings = extractTLSFindings(parsedUrl);
    allFindings.push(...tlsFindings);
  }
  const tlsInfo = extractTLSInfo(parsedUrl, headers);

  // 4. Header analysis
  let headerAnalysis;
  if (opts.checkHeaders) {
    const { analysis, findings } = analyseHeaders(headers);
    headerAnalysis = analysis;
    allFindings.push(...findings);
  }

  // 5. CSP analysis
  let cspAnalysis;
  if (opts.checkCSP) {
    const cspHeader = headers['content-security-policy'];
    const { analysis, findings } = analyseCSP(cspHeader);
    cspAnalysis = analysis;
    allFindings.push(...findings);
  }

  // 6. Cookie analysis
  let cookieAnalysis;
  if (opts.checkCookies) {
    const setCookieHeader = headers['set-cookie'] ?? '';
    const setCookieHeaders = setCookieHeader ? setCookieHeader.split('\n').filter(Boolean) : [];
    const { analysis, findings } = analyseCookies(setCookieHeaders, parsedUrl.hostname);
    cookieAnalysis = analysis;
    allFindings.push(...findings);
  }

  // 7. Privacy analysis (using HTML body link/script extraction)
  let privacyAnalysis;
  if (opts.checkPrivacy) {
    try {
      const resourceUrls: string[] = [];
      const srcRegex = /(?:src|href)=["']([^"']+)["']/gi;
      let match;
      while ((match = srcRegex.exec(bodyText)) !== null) {
        const val = match[1];
        if (val && (val.startsWith('http://') || val.startsWith('https://'))) {
          resourceUrls.push(val);
        }
      }
      const { analysis, findings } = analysePrivacy(parsedUrl.hostname, resourceUrls);
      privacyAnalysis = { ...analysis, cookieCount: cookieAnalysis?.total ?? 0 };
      allFindings.push(...findings);
    } catch {
      // Non-fatal
    }
  }

  // 9. Score
  const score = calculateScore(allFindings);
  const grade = scoreToGrade(score);

  return {
    target: { url: parsedUrl.href, timestamp },
    score,
    grade,
    findings: allFindings,
    tls: tlsInfo,
    headers: headerAnalysis,
    cookies: cookieAnalysis,
    csp: cspAnalysis,
    privacy: privacyAnalysis,
    durationMs: Date.now() - start,
  };
}

export { validateAuditUrl, SSRFError } from './urlValidator.js';
export { analyseHeaders } from './headerAuditor.js';
export { analyseCSP } from './cspAuditor.js';
export { analyseCookies } from './cookieAuditor.js';
export { analysePrivacy } from './privacyAuditor.js';
export { calculateScore, scoreToGrade } from './scoreCalculator.js';
export type {
  AuditOptions,
  AuditResult,
  AuditFinding,
  AuditTarget,
  TLSInfo,
  HeaderAnalysis,
  CookieAnalysis,
  CSPAnalysis,
  PrivacyAnalysis,
  Severity,
  FindingCategory,
} from './types.js';
