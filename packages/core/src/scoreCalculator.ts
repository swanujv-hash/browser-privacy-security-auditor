/**
 * Score Calculator – Converts findings into a numeric score and letter grade.
 */

import type { AuditFinding, AuditResult } from './types.js';

const SEVERITY_DEDUCTIONS: Record<string, number> = {
  critical: 25,
  high: 15,
  medium: 8,
  low: 3,
  info: 0,
};

export function calculateScore(findings: AuditFinding[]): number {
  let score = 100;
  for (const finding of findings) {
    score -= SEVERITY_DEDUCTIONS[finding.severity] ?? 0;
  }
  return Math.max(0, Math.min(100, score));
}

export function scoreToGrade(score: number): AuditResult['grade'] {
  if (score >= 95) return 'A+';
  if (score >= 80) return 'A';
  if (score >= 65) return 'B';
  if (score >= 50) return 'C';
  if (score >= 35) return 'D';
  return 'F';
}
