import { Link } from 'react-router-dom';
import { loadHistory } from '../hooks/useAudit';
import styles from './Dashboard.module.css';

function ScoreBadge({ score, grade }: { score: number; grade: string }) {
  const colour =
    score >= 80 ? 'var(--green)' :
    score >= 65 ? 'var(--accent)' :
    score >= 50 ? 'var(--yellow)' :
    score >= 35 ? 'var(--orange)' : 'var(--red)';
  return (
    <span className={styles.scoreBadge} style={{ color, borderColor: colour }}>
      {grade} ({score})
    </span>
  );
}

export default function Dashboard() {
  const history = loadHistory();
  const recent = history.slice(0, 5);

  const stats = {
    totalAudits: history.length,
    avgScore: history.length
      ? Math.round(history.reduce((s, r) => s + r.score, 0) / history.length)
      : 0,
    criticalCount: history.reduce((s, r) => s + r.findings.filter((f) => f.severity === 'critical').length, 0),
    highCount: history.reduce((s, r) => s + r.findings.filter((f) => f.severity === 'high').length, 0),
  };

  return (
    <div className={styles.page}>
      <div className={styles.hero}>
        <h1 className={styles.title}>Security Dashboard</h1>
        <p className={styles.subtitle}>
          Overview of your security audits. Run a new audit to get started.
        </p>
        <Link to="/audit" className={styles.ctaBtn}>
          Run New Audit →
        </Link>
      </div>

      {/* Stats */}
      <div className={styles.statsGrid}>
        <div className={styles.statCard}>
          <div className={styles.statNum}>{stats.totalAudits}</div>
          <div className={styles.statLabel}>Total Audits</div>
        </div>
        <div className={styles.statCard}>
          <div className={styles.statNum} style={{ color: stats.avgScore >= 65 ? 'var(--green)' : 'var(--red)' }}>
            {stats.avgScore}
          </div>
          <div className={styles.statLabel}>Avg Score</div>
        </div>
        <div className={styles.statCard}>
          <div className={styles.statNum} style={{ color: stats.criticalCount > 0 ? 'var(--red)' : 'var(--green)' }}>
            {stats.criticalCount}
          </div>
          <div className={styles.statLabel}>Critical Issues</div>
        </div>
        <div className={styles.statCard}>
          <div className={styles.statNum} style={{ color: stats.highCount > 0 ? 'var(--orange)' : 'var(--green)' }}>
            {stats.highCount}
          </div>
          <div className={styles.statLabel}>High Issues</div>
        </div>
      </div>

      {/* Recent audits */}
      <div className={styles.section}>
        <div className={styles.sectionHeader}>
          <h2 className={styles.sectionTitle}>Recent Audits</h2>
          <Link to="/history" className={styles.seeAll}>See all →</Link>
        </div>
        {recent.length === 0 ? (
          <div className={styles.empty}>
            <p>No audits yet.</p>
            <Link to="/audit" className={styles.emptyLink}>Run your first audit →</Link>
          </div>
        ) : (
          <div className={styles.table}>
            <div className={styles.tableHead}>
              <span>URL</span>
              <span>Score</span>
              <span>Findings</span>
              <span>Date</span>
            </div>
            {recent.map((r, i) => (
              <div key={i} className={styles.tableRow}>
                <span className={styles.tableUrl}>{r.target.url}</span>
                <ScoreBadge score={r.score} grade={r.grade} />
                <span className={styles.tableFinding}>{r.findings.length} issues</span>
                <span className={styles.tableDate}>
                  {new Date(r.target.timestamp).toLocaleDateString()}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Features */}
      <div className={styles.features}>
        {[
          { icon: '🔒', title: 'TLS / HTTPS', desc: 'Verify certificate validity and enforce HTTPS.' },
          { icon: '📋', title: 'Security Headers', desc: 'CSP, HSTS, X-Frame-Options, and 5 more.' },
          { icon: '🍪', title: 'Cookie Security', desc: 'Secure, HttpOnly, SameSite attribute checks.' },
          { icon: '👁️', title: 'Privacy & Trackers', desc: 'Detect third-party trackers and fingerprinting.' },
        ].map(({ icon, title, desc }) => (
          <div key={title} className={styles.featureCard}>
            <div className={styles.featureIcon}>{icon}</div>
            <div>
              <div className={styles.featureTitle}>{title}</div>
              <div className={styles.featureDesc}>{desc}</div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
