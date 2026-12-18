import { useState } from 'react';
import { useAudit } from '../hooks/useAudit';
import AuditResultCard from '../components/AuditResultCard';
import styles from './AuditPage.module.css';

const QUICK_URLS = [
  'https://example.com',
  'https://github.com',
  'https://cloudflare.com',
];

export default function AuditPage() {
  const [url, setUrl] = useState('');
  const [opts, setOpts] = useState({
    checkTLS: true,
    checkHeaders: true,
    checkCookies: true,
    checkCSP: true,
    checkPrivacy: true,
  });
  const { status, result, error, run, reset } = useAudit();

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = url.trim();
    if (!trimmed) return;
    run(trimmed, opts);
  }

  function handleQuick(u: string) {
    setUrl(u);
    run(u, opts);
  }

  const toggleOpt = (key: keyof typeof opts) =>
    setOpts((prev) => ({ ...prev, [key]: !prev[key] }));

  return (
    <div className={styles.page}>
      <div className={styles.hero}>
        <h1 className={styles.title}>Security Audit</h1>
        <p className={styles.subtitle}>
          Analyse any public website for security headers, TLS, CSP, cookies, and privacy issues.
        </p>
      </div>

      <form onSubmit={handleSubmit} className={styles.form} noValidate>
        <div className={styles.inputRow}>
          <label htmlFor="auditUrl" className={styles.inputLabel}>
            Website URL
          </label>
          <div className={styles.inputGroup}>
            <input
              id="auditUrl"
              type="url"
              className={styles.input}
              placeholder="https://example.com"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              autoComplete="off"
              spellCheck={false}
              disabled={status === 'running'}
              required
            />
            <button
              type="submit"
              className={styles.btn}
              disabled={status === 'running' || !url.trim()}
            >
              {status === 'running' ? (
                <span className={styles.spinner} aria-label="Running…" />
              ) : (
                'Audit'
              )}
            </button>
          </div>
        </div>

        {/* Options */}
        <div className={styles.options}>
          {(Object.keys(opts) as (keyof typeof opts)[]).map((key) => (
            <label key={key} className={styles.optLabel}>
              <input
                type="checkbox"
                checked={opts[key]}
                onChange={() => toggleOpt(key)}
                disabled={status === 'running'}
              />
              <span>{key.replace('check', '')}</span>
            </label>
          ))}
        </div>
      </form>

      {/* Quick links */}
      <div className={styles.quickRow}>
        <span className={styles.quickLabel}>Quick test:</span>
        {QUICK_URLS.map((u) => (
          <button
            key={u}
            className={styles.quickBtn}
            onClick={() => handleQuick(u)}
            disabled={status === 'running'}
            type="button"
          >
            {u.replace('https://', '')}
          </button>
        ))}
      </div>

      {/* Error */}
      {status === 'error' && error && (
        <div className={styles.error} role="alert">
          <strong>Error:</strong> {error}
          <button className={styles.clearBtn} onClick={reset} type="button">Dismiss</button>
        </div>
      )}

      {/* Result */}
      {result && <AuditResultCard result={result} />}
    </div>
  );
}
