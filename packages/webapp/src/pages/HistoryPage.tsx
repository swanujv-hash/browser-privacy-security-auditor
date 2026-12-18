import { useState } from 'react';
import { loadHistory, clearHistory } from '../hooks/useAudit';
import AuditResultCard from '../components/AuditResultCard';
import styles from './HistoryPage.module.css';

export default function HistoryPage() {
  const [history, setHistory] = useState(() => loadHistory());
  const [selected, setSelected] = useState<number | null>(null);
  const [search, setSearch] = useState('');

  const filtered = history.filter((r) =>
    r.target.url.toLowerCase().includes(search.toLowerCase())
  );

  function handleClear() {
    if (window.confirm('Delete all audit history? This cannot be undone.')) {
      clearHistory();
      setHistory([]);
      setSelected(null);
    }
  }

  function handleExport() {
    const data = JSON.stringify(history, null, 2);
    const blob = new Blob([data], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `bpsa-history-${new Date().toISOString().split('T')[0]}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className={styles.page}>
      <div className={styles.headerRow}>
        <div>
          <h1 className={styles.title}>Audit History</h1>
          <p className={styles.subtitle}>{history.length} audit{history.length !== 1 ? 's' : ''} stored locally</p>
        </div>
        <div className={styles.actions}>
          <button className={styles.btnOutline} onClick={handleExport} disabled={history.length === 0} type="button">
            Export JSON
          </button>
          <button className={styles.btnDanger} onClick={handleClear} disabled={history.length === 0} type="button">
            Clear History
          </button>
        </div>
      </div>

      {history.length > 0 && (
        <input
          type="search"
          className={styles.search}
          placeholder="Filter by URL…"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      )}

      {filtered.length === 0 ? (
        <div className={styles.empty}>
          <p>
            {history.length === 0
              ? 'No audit history yet. Run an audit to see results here.'
              : 'No results match your filter.'}
          </p>
        </div>
      ) : (
        <div className={styles.layout}>
          <div className={styles.list}>
            {filtered.map((r, i) => {
              const colour =
                r.score >= 80 ? 'var(--green)' :
                r.score >= 50 ? 'var(--yellow)' : 'var(--red)';
              return (
                <button
                  key={i}
                  className={`${styles.listItem} ${selected === i ? styles.listItemActive : ''}`}
                  onClick={() => setSelected(selected === i ? null : i)}
                  type="button"
                >
                  <span
                    className={styles.listScore}
                    style={{ color: colour, borderColor: colour }}
                  >
                    {r.grade}
                  </span>
                  <div className={styles.listMeta}>
                    <span className={styles.listUrl}>{r.target.url}</span>
                    <span className={styles.listDate}>
                      {new Date(r.target.timestamp).toLocaleString()} · {r.findings.length} issues
                    </span>
                  </div>
                </button>
              );
            })}
          </div>
          {selected !== null && filtered[selected] && (
            <div className={styles.detail}>
              <AuditResultCard result={filtered[selected]} />
            </div>
          )}
        </div>
      )}
    </div>
  );
}
