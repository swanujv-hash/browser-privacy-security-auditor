/**
 * CLI Formatter – Renders AuditResult to the terminal.
 */

import type { AuditResult, AuditFinding, Severity } from '@bpsa/core';

// ANSI escape codes (no external chalk dependency at runtime for safety)
const C = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  red: '\x1b[31m',
  brightRed: '\x1b[91m',
  yellow: '\x1b[33m',
  green: '\x1b[32m',
  cyan: '\x1b[36m',
  blue: '\x1b[34m',
  magenta: '\x1b[35m',
  white: '\x1b[37m',
  grey: '\x1b[90m',
  bgRed: '\x1b[41m',
  bgYellow: '\x1b[43m',
  bgGreen: '\x1b[42m',
};

function severityColour(s: Severity): string {
  switch (s) {
    case 'critical': return C.bgRed + C.bold;
    case 'high': return C.brightRed + C.bold;
    case 'medium': return C.yellow;
    case 'low': return C.cyan;
    case 'info': return C.grey;
  }
}

function gradeColour(grade: string): string {
  if (grade === 'A+' || grade === 'A') return C.green + C.bold;
  if (grade === 'B') return C.cyan + C.bold;
  if (grade === 'C') return C.yellow + C.bold;
  if (grade === 'D') return C.yellow;
  return C.red + C.bold;
}

function hr(char = '─', len = 60): string {
  return char.repeat(len);
}

export function formatResult(result: AuditResult, verbose = false): string {
  const lines: string[] = [];
  const push = (s = '') => lines.push(s);

  push(`\n${C.bold}${C.cyan}╔══════════════════════════════════════════════════════════╗${C.reset}`);
  push(`${C.bold}${C.cyan}║      Browser Privacy & Security Auditor – Report          ║${C.reset}`);
  push(`${C.bold}${C.cyan}╚══════════════════════════════════════════════════════════╝${C.reset}\n`);

  push(`${C.bold}Target   :${C.reset} ${result.target.url}`);
  push(`${C.bold}Scanned  :${C.reset} ${new Date(result.target.timestamp).toLocaleString()}`);
  push(`${C.bold}Duration :${C.reset} ${result.durationMs}ms`);

  const gc = gradeColour(result.grade);
  push(`${C.bold}Score    :${C.reset} ${C.bold}${result.score}/100${C.reset}  Grade: ${gc}${result.grade}${C.reset}`);
  push('');
  push(hr());

  // Findings summary
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of result.findings) {
    bySeverity[f.severity]++;
  }

  push(`\n${C.bold}Findings Summary:${C.reset}`);
  push(`  ${C.bgRed}${C.bold} CRITICAL ${C.reset} ${bySeverity.critical}`);
  push(`  ${C.brightRed}${C.bold}HIGH     ${C.reset} ${bySeverity.high}`);
  push(`  ${C.yellow}MEDIUM   ${C.reset} ${bySeverity.medium}`);
  push(`  ${C.cyan}LOW      ${C.reset} ${bySeverity.low}`);
  push(`  ${C.grey}INFO     ${C.reset} ${bySeverity.info}`);
  push('');
  push(hr());

  // Detailed findings
  if (result.findings.length > 0) {
    push(`\n${C.bold}Detailed Findings:${C.reset}\n`);
    const ordered: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
    const sorted = [...result.findings].sort(
      (a, b) => ordered.indexOf(a.severity) - ordered.indexOf(b.severity)
    );
    for (const finding of sorted) {
      const sc = severityColour(finding.severity);
      push(`${sc}[${finding.severity.toUpperCase()}]${C.reset} ${C.bold}${finding.title}${C.reset}`);
      push(`  ${C.grey}Category:${C.reset} ${finding.category}`);
      push(`  ${finding.description}`);
      push(`  ${C.green}Fix:${C.reset} ${finding.recommendation}`);
      if (verbose && finding.evidence) {
        push(`  ${C.grey}Evidence:${C.reset} ${finding.evidence}`);
      }
      if (verbose && finding.reference) {
        push(`  ${C.blue}Ref:${C.reset} ${finding.reference}`);
      }
      push('');
    }
  } else {
    push(`\n${C.green}${C.bold}✓ No security findings. The site looks well-configured!${C.reset}\n`);
  }

  push(hr());
  push(`\n${C.grey}BPSA v1.0.0 | https://github.com/browser-privacy-security-auditor${C.reset}\n`);

  return lines.join('\n');
}

export function formatJSON(result: AuditResult): string {
  return JSON.stringify(result, null, 2);
}

export function formatCSV(result: AuditResult): string {
  const headers = ['severity', 'category', 'title', 'description', 'recommendation'];
  const rows = [headers.join(',')];
  for (const f of result.findings) {
    const row = [
      f.severity,
      f.category,
      `"${f.title.replace(/"/g, '""')}"`,
      `"${f.description.replace(/"/g, '""')}"`,
      `"${f.recommendation.replace(/"/g, '""')}"`,
    ];
    rows.push(row.join(','));
  }
  return rows.join('\n');
}
