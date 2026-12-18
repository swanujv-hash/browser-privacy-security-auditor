/**
 * CSP Auditor – Parses and grades Content-Security-Policy headers.
 */

import type { AuditFinding, CSPAnalysis } from './types.js';

const UNSAFE_DIRECTIVES = ["'unsafe-inline'", "'unsafe-eval'", "'unsafe-hashes'"];
const WILDCARD = '*';

export function analyseCSP(
  cspHeader: string | undefined
): { analysis: CSPAnalysis; findings: AuditFinding[] } {
  if (!cspHeader) {
    return {
      analysis: { present: false, score: 0, directives: {}, issues: [] },
      findings: [],
    };
  }

  const directives: Record<string, string[]> = {};
  const issues: string[] = [];
  const findings: AuditFinding[] = [];
  let score = 100;

  const parts = cspHeader.split(';').map((p) => p.trim()).filter(Boolean);
  for (const part of parts) {
    const [name, ...values] = part.split(/\s+/);
    if (name) {
      directives[name.toLowerCase()] = values;
    }
  }

  // Check for default-src
  if (!directives['default-src'] && !directives['script-src']) {
    issues.push('No default-src or script-src directive');
    score -= 20;
    findings.push({
      id: 'csp-no-default',
      category: 'csp',
      severity: 'high',
      title: 'CSP missing default-src directive',
      description: 'Without a default-src directive, CSP provides incomplete protection.',
      recommendation: "Add a restrictive default-src directive, e.g. default-src 'self'",
      reference: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/default-src',
    });
  }

  // Check for unsafe-inline / unsafe-eval
  for (const [directive, values] of Object.entries(directives)) {
    for (const unsafe of UNSAFE_DIRECTIVES) {
      if (values.includes(unsafe)) {
        issues.push(`${directive} contains ${unsafe}`);
        score -= 15;
        findings.push({
          id: `csp-${directive}-${unsafe.replace(/'/g, '')}`,
          category: 'csp',
          severity: unsafe === "'unsafe-eval'" ? 'high' : 'medium',
          title: `CSP ${directive} uses ${unsafe}`,
          description: `Using ${unsafe} in ${directive} significantly weakens CSP protection.`,
          recommendation: `Remove ${unsafe} from ${directive} and use nonces or hashes instead.`,
          evidence: `${directive}: ${values.join(' ')}`,
          reference: 'https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html',
        });
      }
    }

    // Check for wildcard sources
    if (values.includes(WILDCARD)) {
      issues.push(`${directive} uses wildcard '*'`);
      score -= 10;
      findings.push({
        id: `csp-${directive}-wildcard`,
        category: 'csp',
        severity: 'medium',
        title: `CSP ${directive} uses wildcard source`,
        description: `A wildcard in ${directive} allows loading resources from any origin.`,
        recommendation: `Replace '*' with explicit, trusted origins.`,
        evidence: `${directive}: ${values.join(' ')}`,
      });
    }
  }

  // Check upgrade-insecure-requests
  if (!directives['upgrade-insecure-requests'] && !directives['block-all-mixed-content']) {
    issues.push('Missing upgrade-insecure-requests directive');
    score -= 5;
    findings.push({
      id: 'csp-no-upgrade',
      category: 'mixed-content',
      severity: 'low',
      title: 'CSP missing upgrade-insecure-requests',
      description: 'Adding upgrade-insecure-requests ensures mixed content is upgraded to HTTPS.',
      recommendation: 'Add upgrade-insecure-requests to your CSP.',
    });
  }

  return {
    analysis: {
      present: true,
      score: Math.max(0, score),
      directives,
      issues,
    },
    findings,
  };
}
