import { useState, useCallback } from 'react';
import { runAudit } from '@bpsa/core';
import type { AuditResult, AuditOptions } from '@bpsa/core';

export type AuditStatus = 'idle' | 'running' | 'success' | 'error';

const HISTORY_KEY = 'bpsa_audit_history';
const MAX_HISTORY = 20;

function saveToHistory(result: AuditResult): void {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    const history: AuditResult[] = raw ? (JSON.parse(raw) as AuditResult[]) : [];
    history.unshift(result);
    localStorage.setItem(HISTORY_KEY, JSON.stringify(history.slice(0, MAX_HISTORY)));
  } catch {
    // Ignore storage errors
  }
}

export function loadHistory(): AuditResult[] {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    return raw ? (JSON.parse(raw) as AuditResult[]) : [];
  } catch {
    return [];
  }
}

export function clearHistory(): void {
  try {
    localStorage.removeItem(HISTORY_KEY);
  } catch {
    // Ignore
  }
}

export function useAudit() {
  const [status, setStatus] = useState<AuditStatus>('idle');
  const [result, setResult] = useState<AuditResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const run = useCallback(async (url: string, options?: AuditOptions) => {
    setStatus('running');
    setError(null);
    setResult(null);

    try {
      const r = await runAudit(url, options);
      setResult(r);
      setStatus('success');
      saveToHistory(r);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
      setStatus('error');
    }
  }, []);

  const reset = useCallback(() => {
    setStatus('idle');
    setResult(null);
    setError(null);
  }, []);

  return { status, result, error, run, reset };
}
