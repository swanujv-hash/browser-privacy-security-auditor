import type { AuditResult, Severity } from '@bpsa/core';
import styles from './AuditResultCard.module.css';

interface Props {
  result: AuditResult;
}

const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

function gradeClass(grade: string) {
  if (grade === 'A+' || grade === 'A') return styles.gradeA;
  if (grade === 'B') return styles.gradeB;
  if (grade === 'C') return styles.gradeC;
  if (grade === 'D') return styles.gradeD;
  return styles.gradeF;
}

function categoryLabel(cat: string): string {
  const map: Record<string, string> = {
    tls: 'TLS/HTTPS', headers: 'Headers', cookies: 'Cookies',
    csp: 'CSP', privacy: 'Privacy', 'mixed-content': 'Mixed Content',
    redirects: 'Redirects', fingerprinting: 'Fingerprinting',
    tracker: 'Trackers', permissions: 'Permissions',
  };
  return map[cat] ?? cat;
}

export default function AuditResultCard({ result }: Props) {
  const sorted = [...result.findings].sort(
    (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)
  );

  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of result.findings) counts[f.severity]++;

  return (
    <div className={styles.card}>
      {/* Score header */}
      <div className={styles.header}>
        <div className={`${styles.scoreCircle} ${gradeClass(result.grade)}`}>
          <span className={styles.scoreNum}>{result.score}</span>
          <span className={styles.scoreMax}>/100</span>
        </div>
        <div className={styles.headerMeta}>
          <div className={`${styles.grade} ${gradeClass(result.grade)}`}>{result.grade}</div>
          <div className={styles.url}>{result.target.url}</div>
          <div className={styles.meta}>
            Scanned {new Date(result.target.timestamp).toLocaleString()} · {result.durationMs}ms
          </div>
        </div>
      </div>

      {/* Summary badges */}
      <div className={styles.summary}>
        {(['critical', 'high', 'medium', 'low', 'info'] as Severity[]).map((sev) => (
          <div key={sev} className={`${styles.summaryBadge} ${styles[`sev_${sev}`]}`}>
            <span className={styles.badgeCount}>{counts[sev]}</span>
            <span className={styles.badgeLabel}>{sev}</span>
          </div>
        ))}
      </div>

      {/* Category breakdown */}
      {result.headers && (
        <div className={styles.section}>
          <h3 className={styles.sectionTitle}>Security Headers</h3>
          <div className={styles.pillRow}>
            {result.headers.present.map((h) => (
              <span key={h} className={`${styles.pill} ${styles.pillOk}`}>{h}</span>
            ))}
            {result.headers.missing.map((h) => (
              <span key={h} className={`${styles.pill} ${styles.pillFail}`}>{h}</span>
            ))}
          </div>
        </div>
      )}

      {/* Findings */}
      {sorted.length > 0 ? (
        <div className={styles.section}>
          <h3 className={styles.sectionTitle}>Findings ({sorted.length})</h3>
          <div className={styles.findingsList}>
            {sorted.map((f, i) => (
              <details key={f.id ?? i} className={styles.finding}>
                <summary className={styles.findingSummary}>
                  <span className={`${styles.sev} ${styles[`sev_${f.severity}`]}`}>
                    {f.severity}
                  </span>
                  <span className={styles.findingTitle}>{f.title}</span>
                  <span className={styles.findingCat}>{categoryLabel(f.category)}</span>
                </summary>
                <div className={styles.findingBody}>
                  <p>{f.description}</p>
                  <p className={styles.fix}>
                    <strong>Fix:</strong> {f.recommendation}
                  </p>
                  {f.evidence && (
                    <pre className={styles.evidence}>{f.evidence}</pre>
                  )}
                  {f.reference && (
                    <a href={f.reference} target="_blank" rel="noopener noreferrer" className={styles.ref}>
                      Reference ↗
                    </a>
                  )}
                </div>
              </details>
            ))}
          </div>
        </div>
      ) : (
        <div className={styles.clean}>
          <span className={styles.cleanIcon}>✓</span>
          <span>No security issues found!</span>
        </div>
      )}
    </div>
  );
}
