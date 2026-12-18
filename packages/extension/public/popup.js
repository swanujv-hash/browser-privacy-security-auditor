/**
 * BPSA Extension – Popup Script
 * Requests audit data from the background service worker and renders the UI.
 */

'use strict';

// ─── DOM refs ─────────────────────────────────────────────────────────────────
const scoreValue    = document.getElementById('scoreValue');
const scoreCircle   = document.getElementById('scoreCircle');
const gradeDisplay  = document.getElementById('gradeDisplay');
const siteUrl       = document.getElementById('siteUrl');
const loadingSection = document.getElementById('loadingSection');
const errorSection  = document.getElementById('errorSection');
const errorMessage  = document.getElementById('errorMessage');
const badgesSection = document.getElementById('badgesSection');
const findingsSection = document.getElementById('findingsSection');
const findingsList  = document.getElementById('findingsList');
const cleanSection  = document.getElementById('cleanSection');
const rerunBtn      = document.getElementById('rerunAudit');
const dashboardBtn  = document.getElementById('openDashboard');

// ─── Helpers ──────────────────────────────────────────────────────────────────

function show(el) { el.classList.remove('hidden'); }
function hide(el) { el.classList.add('hidden'); }

function gradeClass(grade) {
  const map = { 'A+': 'grade-a-plus', 'A': 'grade-a', 'B': 'grade-b', 'C': 'grade-c', 'D': 'grade-d', 'F': 'grade-f' };
  return map[grade] || 'grade-f';
}

function gradeColour(grade) {
  if (grade === 'A+' || grade === 'A') return '#3fb950';
  if (grade === 'B') return '#58a6ff';
  if (grade === 'C') return '#d29922';
  if (grade === 'D') return '#f0883e';
  return '#f85149';
}

function severityClass(sev) {
  return `sev-${sev}`;
}

function truncate(str, max) {
  return str.length > max ? str.substring(0, max) + '…' : str;
}

function sanitiseText(str) {
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}

// ─── Badge helpers ────────────────────────────────────────────────────────────

function setBadge(id, findings, categories) {
  const el = document.getElementById(id);
  if (!el) return;
  const related = findings.filter((f) => categories.includes(f.category));
  if (related.length === 0) {
    el.className = 'badge ok';
  } else if (related.some((f) => f.severity === 'critical' || f.severity === 'high')) {
    el.className = 'badge fail';
  } else {
    el.className = 'badge warn';
  }
}

// ─── Render ───────────────────────────────────────────────────────────────────

function renderResult(result) {
  hide(loadingSection);
  hide(errorSection);

  // Score
  scoreValue.textContent = String(result.score);
  gradeDisplay.textContent = result.grade;
  gradeDisplay.style.color = gradeColour(result.grade);
  scoreCircle.className = `score-circle ${gradeClass(result.grade)}`;
  scoreCircle.style.borderColor = gradeColour(result.grade);

  // URL
  const urlText = result.target?.url || 'Unknown URL';
  siteUrl.textContent = truncate(urlText, 50);
  siteUrl.title = urlText;

  // Badges
  show(badgesSection);
  setBadge('badgeTLS', result.findings, ['tls']);
  setBadge('badgeHeaders', result.findings, ['headers']);
  setBadge('badgeCSP', result.findings, ['csp', 'mixed-content']);
  setBadge('badgeCookies', result.findings, ['cookies']);
  setBadge('badgeTrackers', result.findings, ['tracker', 'fingerprinting', 'privacy']);

  // Findings
  if (result.findings.length === 0) {
    show(cleanSection);
    return;
  }

  show(findingsSection);
  findingsList.innerHTML = '';

  const ordered = ['critical', 'high', 'medium', 'low', 'info'];
  const sorted = [...result.findings].sort(
    (a, b) => ordered.indexOf(a.severity) - ordered.indexOf(b.severity)
  );

  for (const finding of sorted.slice(0, 20)) {
    const li = document.createElement('li');
    li.className = 'finding-item';
    li.innerHTML = `
      <span class="finding-severity ${severityClass(finding.severity)}">${sanitiseText(finding.severity)}</span>
      <span class="finding-title">${sanitiseText(finding.title)}</span>
    `;
    li.title = sanitiseText(finding.description);
    findingsList.appendChild(li);
  }

  if (result.findings.length > 20) {
    const li = document.createElement('li');
    li.style.color = 'var(--muted)';
    li.style.fontSize = '11px';
    li.style.padding = '6px 10px';
    li.textContent = `… and ${result.findings.length - 20} more. Open the full dashboard.`;
    findingsList.appendChild(li);
  }
}

function showError(msg) {
  hide(loadingSection);
  errorMessage.textContent = msg;
  show(errorSection);
}

// ─── Load ─────────────────────────────────────────────────────────────────────

function loadAudit() {
  show(loadingSection);
  hide(errorSection);
  hide(badgesSection);
  hide(findingsSection);
  hide(cleanSection);

  chrome.runtime.sendMessage({ type: 'GET_AUDIT' }, (response) => {
    if (chrome.runtime.lastError) {
      showError('Extension error: ' + chrome.runtime.lastError.message);
      return;
    }
    if (!response) {
      showError('No response from background. Reload the page.');
      return;
    }
    if (response.error) {
      showError(response.error);
      return;
    }
    if (response.result) {
      renderResult(response.result);
    }
  });
}

// ─── Events ───────────────────────────────────────────────────────────────────

rerunBtn.addEventListener('click', () => {
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const tab = tabs[0];
    if (tab?.id) {
      chrome.tabs.reload(tab.id, {}, () => {
        setTimeout(loadAudit, 1500);
      });
    }
  });
});

dashboardBtn.addEventListener('click', () => {
  chrome.tabs.create({ url: 'https://github.com/browser-privacy-security-auditor' });
});

// ─── Init ─────────────────────────────────────────────────────────────────────

document.addEventListener('DOMContentLoaded', loadAudit);
