/**
 * Core Audit Engine – Unit Tests
 */

import { validateAuditUrl, SSRFError } from '../src/urlValidator';
import { analyseHeaders } from '../src/headerAuditor';
import { analyseCSP } from '../src/cspAuditor';
import { analyseCookies } from '../src/cookieAuditor';
import { calculateScore, scoreToGrade } from '../src/scoreCalculator';
import { analysePrivacy } from '../src/privacyAuditor';

// ─── URL Validator ────────────────────────────────────────────────────────────

describe('validateAuditUrl', () => {
  test('accepts valid public HTTPS URL', () => {
    expect(() => validateAuditUrl('https://example.com')).not.toThrow();
  });

  test('accepts valid public HTTP URL', () => {
    expect(() => validateAuditUrl('http://example.com')).not.toThrow();
  });

  test('blocks localhost', () => {
    expect(() => validateAuditUrl('http://localhost')).toThrow(SSRFError);
  });

  test('blocks 127.0.0.1', () => {
    expect(() => validateAuditUrl('http://127.0.0.1')).toThrow(SSRFError);
  });

  test('blocks private 192.168.x.x', () => {
    expect(() => validateAuditUrl('http://192.168.1.1')).toThrow(SSRFError);
  });

  test('blocks private 10.x.x.x', () => {
    expect(() => validateAuditUrl('http://10.0.0.1')).toThrow(SSRFError);
  });

  test('blocks private 172.16.x.x', () => {
    expect(() => validateAuditUrl('http://172.16.0.1')).toThrow(SSRFError);
  });

  test('blocks file:// protocol', () => {
    expect(() => validateAuditUrl('file:///etc/passwd')).toThrow(SSRFError);
  });

  test('blocks ftp:// protocol', () => {
    expect(() => validateAuditUrl('ftp://example.com')).toThrow(SSRFError);
  });

  test('throws on invalid URL', () => {
    expect(() => validateAuditUrl('not-a-url')).toThrow(SSRFError);
  });

  test('blocks common internal service ports', () => {
    expect(() => validateAuditUrl('http://example.com:3306')).toThrow(SSRFError);
    expect(() => validateAuditUrl('http://example.com:6379')).toThrow(SSRFError);
  });
});

// ─── Header Auditor ───────────────────────────────────────────────────────────

describe('analyseHeaders', () => {
  test('reports missing security headers', () => {
    const { analysis, findings } = analyseHeaders({});
    expect(analysis.missing.length).toBeGreaterThan(0);
    expect(findings.some((f) => f.id.includes('missing'))).toBe(true);
  });

  test('recognises all required headers present', () => {
    const { analysis } = analyseHeaders({
      'strict-transport-security': 'max-age=31536000; includeSubDomains',
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'referrer-policy': 'strict-origin-when-cross-origin',
      'permissions-policy': 'camera=(), microphone=()',
      'content-security-policy': "default-src 'self'",
      'cross-origin-opener-policy': 'same-origin',
      'cross-origin-resource-policy': 'same-origin',
    });
    expect(analysis.missing.length).toBe(0);
  });

  test('flags information-disclosure headers', () => {
    const { findings } = analyseHeaders({ 'x-powered-by': 'PHP/8.1', 'server': 'Apache/2.4' });
    expect(findings.some((f) => f.id.includes('disclosure'))).toBe(true);
  });

  test('flags HSTS with short max-age', () => {
    const { findings } = analyseHeaders({
      'strict-transport-security': 'max-age=3600',
    });
    expect(findings.some((f) => f.id === 'header-hsts-short')).toBe(true);
  });
});

// ─── CSP Auditor ──────────────────────────────────────────────────────────────

describe('analyseCSP', () => {
  test('reports absent CSP', () => {
    const { analysis } = analyseCSP(undefined);
    expect(analysis.present).toBe(false);
    expect(analysis.score).toBe(0);
  });

  test('detects unsafe-inline', () => {
    const { findings } = analyseCSP("default-src 'self'; script-src 'unsafe-inline'");
    expect(findings.some((f) => f.id.includes('unsafe-inline'))).toBe(true);
  });

  test('detects unsafe-eval', () => {
    const { findings } = analyseCSP("script-src 'unsafe-eval'");
    expect(findings.some((f) => f.id.includes('unsafe-eval'))).toBe(true);
  });

  test('detects wildcard source', () => {
    const { findings } = analyseCSP("default-src *");
    expect(findings.some((f) => f.id.includes('wildcard'))).toBe(true);
  });

  test('scores a strict policy highly', () => {
    const { analysis } = analyseCSP("default-src 'self'; upgrade-insecure-requests");
    expect(analysis.score).toBeGreaterThanOrEqual(80);
  });
});

// ─── Cookie Auditor ───────────────────────────────────────────────────────────

describe('analyseCookies', () => {
  test('flags cookie missing Secure flag', () => {
    const { findings } = analyseCookies(['session=abc123; HttpOnly; SameSite=Strict'], 'example.com');
    expect(findings.some((f) => f.id.includes('no-secure'))).toBe(true);
  });

  test('flags cookie missing HttpOnly flag', () => {
    const { findings } = analyseCookies(['session=abc123; Secure; SameSite=Strict'], 'example.com');
    expect(findings.some((f) => f.id.includes('no-httponly'))).toBe(true);
  });

  test('flags cookie missing SameSite', () => {
    const { findings } = analyseCookies(['session=abc123; Secure; HttpOnly'], 'example.com');
    expect(findings.some((f) => f.id.includes('no-samesite'))).toBe(true);
  });

  test('no findings for secure cookie', () => {
    const { findings } = analyseCookies(
      ['session=abc123; Secure; HttpOnly; SameSite=Strict'],
      'example.com'
    );
    expect(findings.length).toBe(0);
  });

  test('handles empty cookie list', () => {
    const { analysis } = analyseCookies([], 'example.com');
    expect(analysis.total).toBe(0);
  });
});

// ─── Score Calculator ─────────────────────────────────────────────────────────

describe('calculateScore / scoreToGrade', () => {
  test('returns 100 with no findings', () => {
    expect(calculateScore([])).toBe(100);
  });

  test('deducts for high severity finding', () => {
    const score = calculateScore([{ severity: 'high', id: 'x', category: 'headers', title: '', description: '', recommendation: '' }]);
    expect(score).toBe(85);
  });

  test('score never goes below 0', () => {
    const findings = Array.from({ length: 20 }, (_, i) => ({
      severity: 'critical' as const, id: `f${i}`, category: 'headers' as const, title: '', description: '', recommendation: '',
    }));
    expect(calculateScore(findings)).toBe(0);
  });

  test('grades correctly', () => {
    expect(scoreToGrade(100)).toBe('A+');
    expect(scoreToGrade(80)).toBe('A');
    expect(scoreToGrade(65)).toBe('B');
    expect(scoreToGrade(50)).toBe('C');
    expect(scoreToGrade(35)).toBe('D');
    expect(scoreToGrade(0)).toBe('F');
  });
});

// ─── Privacy Auditor ──────────────────────────────────────────────────────────

describe('analysePrivacy', () => {
  test('detects known tracker', () => {
    const { analysis, findings } = analysePrivacy('example.com', [
      'https://www.google-analytics.com/analytics.js',
    ]);
    expect(analysis.trackers).toContain('google-analytics.com');
    expect(findings.some((f) => f.category === 'tracker')).toBe(true);
  });

  test('detects fingerprinting patterns', () => {
    const { analysis } = analysePrivacy('example.com', [
      'https://cdn.example.com/fingerprintjs.js',
    ]);
    expect(analysis.fingerprinting.length).toBeGreaterThan(0);
  });

  test('no findings for clean page', () => {
    const { findings } = analysePrivacy('example.com', [
      'https://example.com/style.css',
      'https://example.com/app.js',
    ]);
    expect(findings.length).toBe(0);
  });

  test('flags excessive third-party requests', () => {
    const resources = Array.from({ length: 15 }, (_, i) => `https://cdn${i}.other.com/x.js`);
    const { findings } = analysePrivacy('example.com', resources);
    expect(findings.some((f) => f.id === 'privacy-many-third-party')).toBe(true);
  });
});
