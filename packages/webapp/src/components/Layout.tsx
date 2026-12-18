import { NavLink, Outlet } from 'react-router-dom';
import styles from './Layout.module.css';

const NAV = [
  { to: '/', label: 'Dashboard', icon: '⬛' },
  { to: '/audit', label: 'New Audit', icon: '🔍' },
  { to: '/history', label: 'History', icon: '📋' },
  { to: '/about', label: 'About', icon: 'ℹ️' },
];

export default function Layout() {
  return (
    <div className={styles.root}>
      <header className={styles.header}>
        <div className={styles.brand}>
          <svg width="28" height="28" viewBox="0 0 28 28" fill="none" aria-hidden="true">
            <rect width="28" height="28" rx="6" fill="#0d1117"/>
            <path d="M14 3 L23 7 L23 15 C23 20 18.5 24 14 26 C9.5 24 5 20 5 15 L5 7 Z" fill="none" stroke="#58a6ff" strokeWidth="1.5"/>
            <circle cx="14" cy="15" r="3" fill="#3fb950"/>
            <rect x="12.5" y="10" width="3" height="5" rx="1.5" fill="#58a6ff"/>
          </svg>
          <span className={styles.brandName}>BPSA</span>
          <span className={styles.brandTagline}>Privacy &amp; Security Auditor</span>
        </div>
        <nav className={styles.nav} aria-label="Main navigation">
          {NAV.map(({ to, label }) => (
            <NavLink
              key={to}
              to={to}
              end={to === '/'}
              className={({ isActive }) =>
                `${styles.navLink} ${isActive ? styles.navLinkActive : ''}`
              }
            >
              {label}
            </NavLink>
          ))}
        </nav>
      </header>
      <main className={styles.main}>
        <Outlet />
      </main>
      <footer className={styles.footer}>
        <span>BPSA v1.0.0</span>
        <a
          href="https://github.com/browser-privacy-security-auditor"
          target="_blank"
          rel="noopener noreferrer"
        >
          GitHub
        </a>
        <span className={styles.footerNote}>All audits run locally. No data is sent to external servers.</span>
      </footer>
    </div>
  );
}
