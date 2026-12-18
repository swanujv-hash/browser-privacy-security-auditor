/**
 * Cookie Auditor – Analyses cookie security attributes.
 */

import type { AuditFinding, CookieAnalysis } from './types.js';

export interface RawCookie {
  name: string;
  value: string;
  flags: string;
  domain?: string;
  requestDomain?: string;
}

export function analyseCookies(
  setCookieHeaders: string[],
  requestHostname: string
): { analysis: CookieAnalysis; findings: AuditFinding[] } {
  const findings: AuditFinding[] = [];
  const issues: { name: string; issue: string }[] = [];
  let secureCount = 0;
  let httpOnlyCount = 0;
  let sameSiteCount = 0;
  let thirdPartyCount = 0;

  for (const raw of setCookieHeaders) {
    const parts = raw.split(';').map((p) => p.trim());
    const [nameValue, ...attrs] = parts;
    const name = nameValue?.split('=')[0]?.trim() ?? 'unknown';
    const attrLower = attrs.map((a) => a.toLowerCase());
    const flags = attrLower.join('; ');

    const hasSecure = attrLower.some((a) => a === 'secure');
    const hasHttpOnly = attrLower.some((a) => a === 'httponly');
    const hasSameSite = attrLower.some((a) => a.startsWith('samesite'));
    const domainAttr = attrs.find((a) => a.toLowerCase().startsWith('domain='));
    const domain = domainAttr?.split('=')[1]?.trim();
    const isThirdParty = domain ? !requestHostname.endsWith(domain.replace(/^\./, '')) : false;

    if (hasSecure) secureCount++;
    if (hasHttpOnly) httpOnlyCount++;
    if (hasSameSite) sameSiteCount++;
    if (isThirdParty) thirdPartyCount++;

    if (!hasSecure) {
      issues.push({ name, issue: 'Missing Secure flag' });
      findings.push({
        id: `cookie-no-secure-${name}`,
        category: 'cookies',
        severity: 'high',
        title: `Cookie "${name}" missing Secure flag`,
        description: 'The Secure flag prevents the cookie from being transmitted over unencrypted HTTP.',
        recommendation: `Add the Secure attribute to the "${name}" cookie.`,
        evidence: raw.substring(0, 200),
      });
    }

    if (!hasHttpOnly) {
      issues.push({ name, issue: 'Missing HttpOnly flag' });
      findings.push({
        id: `cookie-no-httponly-${name}`,
        category: 'cookies',
        severity: 'medium',
        title: `Cookie "${name}" missing HttpOnly flag`,
        description: 'Without HttpOnly, the cookie is accessible via JavaScript and vulnerable to XSS theft.',
        recommendation: `Add the HttpOnly attribute to the "${name}" cookie.`,
        evidence: raw.substring(0, 200),
      });
    }

    if (!hasSameSite) {
      issues.push({ name, issue: 'Missing SameSite attribute' });
      findings.push({
        id: `cookie-no-samesite-${name}`,
        category: 'cookies',
        severity: 'medium',
        title: `Cookie "${name}" missing SameSite attribute`,
        description: 'Without SameSite, the cookie is vulnerable to CSRF attacks.',
        recommendation: `Add SameSite=Strict or SameSite=Lax to the "${name}" cookie.`,
        evidence: raw.substring(0, 200),
      });
    }

    // Check for overly permissive SameSite=None
    if (attrLower.some((a) => a === 'samesite=none') && !hasSecure) {
      findings.push({
        id: `cookie-samesite-none-no-secure-${name}`,
        category: 'cookies',
        severity: 'high',
        title: `Cookie "${name}" has SameSite=None without Secure`,
        description: 'SameSite=None requires the Secure flag to be valid in modern browsers.',
        recommendation: 'Add the Secure flag when using SameSite=None.',
        evidence: flags,
      });
    }
  }

  return {
    analysis: {
      total: setCookieHeaders.length,
      secure: secureCount,
      httpOnly: httpOnlyCount,
      sameSite: sameSiteCount,
      thirdParty: thirdPartyCount,
      issues,
    },
    findings,
  };
}
