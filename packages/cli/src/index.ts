#!/usr/bin/env node
/**
 * BPSA CLI – Browser Privacy and Security Auditor
 *
 * Usage:
 *   bpsa audit <url> [options]
 *   bpsa audit https://example.com --format json --output report.json
 *   bpsa audit https://example.com --verbose
 *   bpsa batch <url1> <url2> ...
 */

import { Command, Option } from 'commander';
import * as fs from 'fs';
import * as path from 'path';
import { runAudit } from '@bpsa/core';
import { formatResult, formatJSON, formatCSV } from './formatter';

const program = new Command();

program
  .name('bpsa')
  .description('Browser Privacy and Security Auditor – CLI')
  .version('1.0.0');

// ─── audit command ────────────────────────────────────────────────────────────

program
  .command('audit <url>')
  .description('Run a full security and privacy audit on a URL')
  .addOption(
    new Option('-f, --format <format>', 'Output format')
      .choices(['text', 'json', 'csv'])
      .default('text')
  )
  .option('-o, --output <file>', 'Write output to file instead of stdout')
  .option('-v, --verbose', 'Show evidence and references for findings')
  .option('--no-tls', 'Skip TLS checks')
  .option('--no-headers', 'Skip header checks')
  .option('--no-cookies', 'Skip cookie checks')
  .option('--no-csp', 'Skip CSP checks')
  .option('--no-privacy', 'Skip privacy checks')
  .option('--timeout <ms>', 'Request timeout in milliseconds', '15000')
  .action(async (url: string, opts) => {
    process.stdout.write(`\nAuditing ${url} ...\n`);

    let result;
    try {
      result = await runAudit(url, {
        checkTLS: opts.tls !== false,
        checkHeaders: opts.headers !== false,
        checkCookies: opts.cookies !== false,
        checkCSP: opts.csp !== false,
        checkPrivacy: opts.privacy !== false,
        timeout: parseInt(opts.timeout, 10) || 15000,
      });
    } catch (err) {
      process.stderr.write(`\nFatal error: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exit(1);
    }

    let output: string;
    switch (opts.format) {
      case 'json': output = formatJSON(result); break;
      case 'csv': output = formatCSV(result); break;
      default: output = formatResult(result, opts.verbose ?? false);
    }

    if (opts.output) {
      const outPath = path.resolve(opts.output);
      // Prevent path traversal
      const cwd = process.cwd();
      if (!outPath.startsWith(cwd)) {
        process.stderr.write('Error: Output path must be within the current directory.\n');
        process.exit(1);
      }
      fs.writeFileSync(outPath, output, 'utf8');
      process.stdout.write(`\nReport saved to: ${outPath}\n`);
    } else {
      process.stdout.write(output + '\n');
    }

    // Exit with non-zero code if critical findings exist
    const hasCritical = result.findings.some((f) => f.severity === 'critical');
    process.exit(hasCritical ? 1 : 0);
  });

// ─── batch command ────────────────────────────────────────────────────────────

program
  .command('batch <urls...>')
  .description('Audit multiple URLs and produce a summary report')
  .addOption(
    new Option('-f, --format <format>', 'Output format')
      .choices(['text', 'json'])
      .default('text')
  )
  .option('-o, --output <file>', 'Write combined report to file')
  .option('--concurrency <n>', 'Number of parallel audits', '3')
  .action(async (urls: string[], opts) => {
    const concurrency = Math.min(parseInt(opts.concurrency, 10) || 3, 10);
    const results: import('@bpsa/core').AuditResult[] = [];

    // Simple concurrency pool
    const queue = [...urls];
    const workers = Array.from({ length: concurrency }, async () => {
      while (queue.length > 0) {
        const url = queue.shift()!;
        process.stdout.write(`  Auditing ${url} ...\n`);
        try {
          const r = await runAudit(url, { timeout: 15000 });
          results.push(r);
        } catch (err) {
          process.stderr.write(`  Error auditing ${url}: ${err instanceof Error ? err.message : String(err)}\n`);
        }
      }
    });
    await Promise.all(workers);

    if (opts.format === 'json') {
      const out = JSON.stringify(results, null, 2);
      if (opts.output) {
        fs.writeFileSync(path.resolve(opts.output), out, 'utf8');
      } else {
        process.stdout.write(out + '\n');
      }
    } else {
      const lines: string[] = ['\n=== Batch Audit Summary ===\n'];
      for (const r of results) {
        lines.push(`${r.target.url.padEnd(50)} Score: ${r.score}/100  Grade: ${r.grade}  Findings: ${r.findings.length}`);
      }
      lines.push('');
      const out = lines.join('\n');
      if (opts.output) {
        fs.writeFileSync(path.resolve(opts.output), out, 'utf8');
      } else {
        process.stdout.write(out + '\n');
      }
    }
  });

// ─── version command ──────────────────────────────────────────────────────────

program.parse(process.argv);
