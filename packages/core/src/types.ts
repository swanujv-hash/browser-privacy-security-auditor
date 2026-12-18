/**
 * Core Audit Engine – Types
 * All shared interfaces used across CLI, extension, and webapp.
 */

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type FindingCategory =
  | 'tls'
  | 'headers'
  | 'cookies'
  | 'csp'
  | 'privacy'
  | 'mixed-content'
  | 'redirects'
  | 'fingerprinting'
  | 'tracker'
  | 'permissions';

export interface AuditFinding {
  id: string;
  category: FindingCategory;
  severity: Severity;
  title: string;
  description: string;
  recommendation: string;
  evidence?: string;
  reference?: string;
}

export interface TLSInfo {
  protocol: string;
  cipherSuite: string;
  validFrom: string;
  validTo: string;
  issuer: string;
  subject: string;
  daysUntilExpiry: number;
  selfSigned: boolean;
}

export interface HeaderAnalysis {
  present: string[];
  missing: string[];
  misconfigured: { header: string; value: string; issue: string }[];
}

export interface CookieAnalysis {
  total: number;
  secure: number;
  httpOnly: number;
  sameSite: number;
  thirdParty: number;
  issues: { name: string; issue: string }[];
}

export interface CSPAnalysis {
  present: boolean;
  score: number;
  directives: Record<string, string[]>;
  issues: string[];
}

export interface PrivacyAnalysis {
  trackers: string[];
  fingerprinting: string[];
  thirdPartyRequests: number;
  cookieCount: number;
}

export interface AuditTarget {
  url: string;
  timestamp: string;
  resolvedIP?: string;
}

export interface AuditResult {
  target: AuditTarget;
  score: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  findings: AuditFinding[];
  tls?: TLSInfo;
  headers?: HeaderAnalysis;
  cookies?: CookieAnalysis;
  csp?: CSPAnalysis;
  privacy?: PrivacyAnalysis;
  durationMs: number;
  error?: string;
}

export interface AuditOptions {
  checkTLS?: boolean;
  checkHeaders?: boolean;
  checkCookies?: boolean;
  checkCSP?: boolean;
  checkPrivacy?: boolean;
  timeout?: number;
  followRedirects?: boolean;
  userAgent?: string;
}
