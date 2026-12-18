/**
 * Header Auditor – Analyses HTTP security headers.
 */

import type { AuditFinding, HeaderAnalysis } from './types.js';

const REQUIRED_HEADERS: Record<string, { desc: string; ref: string }> = {
  'strict-transport-security': {
    desc: 'HTTP Strict Transport Security (HSTS) forces HTTPS connections.',
    ref: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security',
  },
  'x-content-type-options': {
    desc: 'Prevents MIME-type sniffing attacks.',
    ref: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options',
  },
  'x-frame-options': {
    desc: 'Prevents clickjacking by controlling iframe embedding.',
    ref: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options',
  },
  'referrer-policy': {
    desc: 'Controls how much referrer info is sent with requests.',
    ref: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy',
  },
  'permissions-policy': {
    desc: 'Restricts browser features (camera, microphone, geolocation).',
    ref: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy',
  },
  'content-security-policy': {
    desc: 'Restricts resources the browser is allowed to load.',
    ref: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy',
  },
  'cross-origin-opener-policy': {
    desc: 'Isolates browsing context from cross-origin documents.',
    ref: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy',
  },
  'cross-origin-resource-policy': {
    desc: 'Prevents cross-origin read of responses.',
    ref: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Resource-Policy',
  },
};

const DANGEROUS_HEADERS = [
  'server',
  'x-powered-by',
  'x-aspnet-version',
  'x-aspnetmvc-version',
];

export function analyseHeaders(
  responseHeaders: Record<string, string>
): { analysis: HeaderAnalysis; findings: AuditFinding[] } {
  const normalised: Record<string, string> = {};
  for (const [k, v] of Object.entries(responseHeaders)) {
    normalised[k.toLowerCase()] = v;
  }

  const present: string[] = [];
  const missing: string[] = [];
  const misconfigured: { header: string; value: string; issue: string }[] = [];
  const findings: AuditFinding[] = [];

  // Check required headers
  for (const [header, meta] of Object.entries(REQUIRED_HEADERS)) {
    if (normalised[header]) {
      present.push(header);
      // Validate known bad values
      if (header === 'x-content-type-options' && normalised[header].toLowerCase() !== 'nosniff') {
        misconfigured.push({ header, value: normalised[header], issue: 'Value should be "nosniff"' });
        findings.push({
          id: `header-xct-misconfigured`,
          category: 'headers',
          severity: 'medium',
          title: 'X-Content-Type-Options misconfigured',
          description: `Value is "${normalised[header]}" but should be "nosniff".`,
          recommendation: 'Set X-Content-Type-Options: nosniff',
          evidence: `${header}: ${normalised[header]}`,
          reference: meta.ref,
        });
      }
      if (header === 'strict-transport-security') {
        const hsts = normalised[header].toLowerCase();
        const maxAgeMatch = hsts.match(/max-age=(\d+)/);
        const maxAge = maxAgeMatch ? parseInt(maxAgeMatch[1], 10) : 0;
        if (maxAge < 31536000) {
          misconfigured.push({ header, value: normalised[header], issue: 'max-age should be at least 31536000 (1 year)' });
          findings.push({
            id: 'header-hsts-short',
            category: 'tls',
            severity: 'medium',
            title: 'HSTS max-age too short',
            description: `HSTS max-age is ${maxAge}s, minimum recommended is 31536000s (1 year).`,
            recommendation: 'Set Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
            evidence: `${header}: ${normalised[header]}`,
            reference: meta.ref,
          });
        }
      }
    } else {
      missing.push(header);
      findings.push({
        id: `header-missing-${header}`,
        category: 'headers',
        severity: header === 'content-security-policy' ? 'high' : header === 'strict-transport-security' ? 'high' : 'medium',
        title: `Missing security header: ${header}`,
        description: meta.desc,
        recommendation: `Add the ${header} header to all responses.`,
        reference: meta.ref,
      });
    }
  }

  // Flag dangerous information-disclosure headers
  for (const header of DANGEROUS_HEADERS) {
    if (normalised[header]) {
      findings.push({
        id: `header-disclosure-${header}`,
        category: 'headers',
        severity: 'low',
        title: `Information disclosure via ${header} header`,
        description: `The "${header}" header reveals server technology details.`,
        recommendation: `Remove or obscure the "${header}" header.`,
        evidence: `${header}: ${normalised[header]}`,
      });
    }
  }

  return {
    analysis: { present, missing, misconfigured },
    findings,
  };
}
