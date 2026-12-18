import styles from './AboutPage.module.css';

const COMPONENTS = [
  {
    name: 'Core Audit Engine',
    desc: 'Shared TypeScript library that powers all audits. Checks TLS, security headers, CSP, cookies, and privacy trackers. Used by the CLI, extension, and web app.',
    tech: 'TypeScript, Node.js fetch',
  },
  {
    name: 'CLI Tool',
    desc: 'Command-line interface for running single or batch audits. Supports text, JSON, and CSV output. Fully scriptable for CI/CD integration.',
    tech: 'TypeScript, Commander.js',
  },
  {
    name: 'Browser Extension',
    desc: 'Manifest V3 Chrome/Edge extension that audits the current page in real time — capturing response headers and analysing page resources locally.',
    tech: 'Vanilla JS, Chrome Extension APIs (MV3)',
  },
  {
    name: 'Web Application',
    desc: 'React dashboard for running audits, viewing detailed findings, and reviewing history. All audits run client-side — no data is sent to any server.',
    tech: 'React 18, TypeScript, Vite',
  },
];

const CHECKS = [
  { icon: '🔒', name: 'TLS / HTTPS', desc: 'Verifies HTTPS usage and flags HTTP sites.' },
  { icon: '📋', name: 'Security Headers', desc: 'CSP, HSTS, X-Frame-Options, Referrer-Policy, Permissions-Policy, CORP, COOP.' },
  { icon: '📄', name: 'CSP Analysis', desc: 'Parses Content-Security-Policy and flags unsafe-inline, unsafe-eval, wildcards.' },
  { icon: '🍪', name: 'Cookie Security', desc: 'Checks Secure, HttpOnly, SameSite attributes on all Set-Cookie headers.' },
  { icon: '👁️', name: 'Privacy Trackers', desc: 'Detects 30+ known trackers from Google Analytics, Facebook, Hotjar, and more.' },
  { icon: '🧬', name: 'Fingerprinting', desc: 'Flags browser fingerprinting scripts by URL patterns and global API presence.' },
  { icon: '🛡️', name: 'Information Disclosure', desc: 'Detects Server, X-Powered-By headers that reveal server details.' },
  { icon: '⚠️', name: 'SSRF Protection', desc: 'Blocks scans of private IP ranges, localhost, and internal service ports.' },
];

export default function AboutPage() {
  return (
    <div className={styles.page}>
      <div className={styles.hero}>
        <h1 className={styles.title}>About BPSA</h1>
        <p className={styles.subtitle}>
          Browser Privacy &amp; Security Auditor is an open-source toolkit for analysing website security and
          browser privacy posture. It runs all analysis locally — no audit data ever leaves your machine.
        </p>
        <div className={styles.links}>
          <a
            href="https://github.com/browser-privacy-security-auditor"
            target="_blank"
            rel="noopener noreferrer"
            className={styles.link}
          >
            GitHub →
          </a>
          <a
            href="https://github.com/browser-privacy-security-auditor/blob/main/SECURITY.md"
            target="_blank"
            rel="noopener noreferrer"
            className={styles.link}
          >
            Security Policy →
          </a>
        </div>
      </div>

      <section>
        <h2 className={styles.sectionTitle}>What BPSA Checks</h2>
        <div className={styles.checksGrid}>
          {CHECKS.map((c) => (
            <div key={c.name} className={styles.checkCard}>
              <div className={styles.checkIcon}>{c.icon}</div>
              <div>
                <div className={styles.checkName}>{c.name}</div>
                <div className={styles.checkDesc}>{c.desc}</div>
              </div>
            </div>
          ))}
        </div>
      </section>

      <section>
        <h2 className={styles.sectionTitle}>Components</h2>
        <div className={styles.componentList}>
          {COMPONENTS.map((c) => (
            <div key={c.name} className={styles.componentCard}>
              <h3 className={styles.componentName}>{c.name}</h3>
              <p className={styles.componentDesc}>{c.desc}</p>
              <div className={styles.componentTech}>{c.tech}</div>
            </div>
          ))}
        </div>
      </section>

      <section className={styles.privacySection}>
        <h2 className={styles.sectionTitle}>Privacy Commitment</h2>
        <ul className={styles.privacyList}>
          <li>✓ All audits run entirely in your browser or on your machine.</li>
          <li>✓ No audit URLs, results, or personal data are transmitted to any server.</li>
          <li>✓ Audit history is stored only in your browser's localStorage.</li>
          <li>✓ The extension uses only the minimum required permissions.</li>
          <li>✓ No analytics, tracking, or telemetry of any kind.</li>
        </ul>
      </section>
    </div>
  );
}
