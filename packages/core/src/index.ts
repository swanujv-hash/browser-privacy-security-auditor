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

function extractTLSInfo(url: URL, response: Response): TLSInfo | undefined {
  if (url.protocol !== 'https:') return undefined;
  // In Node.js, real TLS info requires lower-level APIs (https module).
  // Here we surface what is available from the response and mark it as partial.
  const headers = response.headers;
  return {
    protocol: 'TLS (details require Node.js https module)',
    cipherSuite: 'N/A',
    validFrom: 'N/A',
    validTo: 'N/A',
    issuer: headers.get('x-ssl-issuer') ?? 'N/A',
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

  // 3. Collect response headers
  const headers: Record<string, string> = {};
  response.headers.forEach((value, key) => {
    headers[key.toLowerCase()] = value;
  });

  // 4. TLS check
  if (opts.checkTLS) {
    const tlsFindings = extractTLSFindings(parsedUrl);
    allFindings.push(...tlsFindings);
  }
  const tlsInfo = extractTLSInfo(parsedUrl, response);

  // 5. Header analysis
  let headerAnalysis;
  if (opts.checkHeaders) {
    const { analysis, findings } = analyseHeaders(headers);
    headerAnalysis = analysis;
    allFindings.push(...findings);
  }

  // 6. CSP analysis
  let cspAnalysis;
  if (opts.checkCSP) {
    const cspHeader = headers['content-security-policy'];
    const { analysis, findings } = analyseCSP(cspHeader);
    cspAnalysis = analysis;
    allFindings.push(...findings);
  }

  // 7. Cookie analysis
  let cookieAnalysis;
  if (opts.checkCookies) {
    const setCookieHeader = headers['set-cookie'] ?? '';
    const setCookieHeaders = setCookieHeader ? setCookieHeader.split('\n').filter(Boolean) : [];
    const { analysis, findings } = analyseCookies(setCookieHeaders, parsedUrl.hostname);
    cookieAnalysis = analysis;
    allFindings.push(...findings);
  }

  // 8. Privacy analysis (using HTML body link/script extraction)
  let privacyAnalysis;
  if (opts.checkPrivacy) {
    try {
      const body = await response.text();
      const resourceUrls: string[] = [];
      const srcRegex = /(?:src|href)=["']([^"']+)["']/gi;
      let match;
      while ((match = srcRegex.exec(body)) !== null) {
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
