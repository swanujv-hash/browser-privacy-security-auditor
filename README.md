# Browser Privacy and Security Auditor (BPSA)

[![CI](https://github.com/YOUR_USERNAME/browser-privacy-security-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/YOUR_USERNAME/browser-privacy-security-auditor/actions)
[![Security](https://github.com/YOUR_USERNAME/browser-privacy-security-auditor/actions/workflows/security.yml/badge.svg)](https://github.com/YOUR_USERNAME/browser-privacy-security-auditor/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A professional, open-source toolkit for auditing browser privacy and website security. Analyses **TLS/HTTPS**, **security headers**, **Content-Security-Policy**, **cookie attributes**, **privacy trackers**, and **browser fingerprinting** — all running locally on your machine.

## 🚀 Features

- **TLS/HTTPS** – Detects plain HTTP, weak cipher suites, and short HSTS max-age
- **Security Headers** – CSP, HSTS, X-Frame-Options, Referrer-Policy, Permissions-Policy, CORP, COOP
- **CSP Analysis** – Parses and grades policies; flags `unsafe-inline`, `unsafe-eval`, wildcards
- **Cookie Security** – Checks `Secure`, `HttpOnly`, `SameSite` on every cookie
- **Privacy & Trackers** – Detects 30+ known trackers (Google Analytics, Facebook, Hotjar, etc.)
- **Fingerprinting Detection** – Identifies browser fingerprinting scripts by pattern and DOM API
- **Information Disclosure** – Flags `Server`, `X-Powered-By`, `X-ASPNet-Version` headers
- **SSRF Protection** – Blocks scans of private IP ranges, localhost, and internal service ports
- **Scoring** – 0–100 score with letter grades (A+ through F)

## 📦 Components

| Component | Description | Location |
|---|---|---|
| **Core Engine** | Shared TypeScript audit library | `packages/core` |
| **CLI** | Command-line tool with text/JSON/CSV output | `packages/cli` |
| **Extension** | Manifest V3 browser extension | `packages/extension` |
| **Web App** | React cybersecurity dashboard | `packages/webapp` |

## 🔧 Installation

### Prerequisites

- Node.js >= 18.0.0
- npm >= 9.0.0

### Setup

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/browser-privacy-security-auditor.git
cd browser-privacy-security-auditor

# Install all dependencies
npm install

# Build all packages
npm run build
```

## 💻 CLI Usage

```bash
# Install globally
npm install -g @bpsa/cli

# Audit a URL (text output)
bpsa audit https://example.com

# Audit with JSON output
bpsa audit https://example.com --format json

# Save report to file
bpsa audit https://example.com --output report.json

# Verbose mode (shows evidence and references)
bpsa audit https://example.com --verbose

# Batch audit multiple URLs
bpsa batch https://example.com https://github.com https://cloudflare.com

# Skip specific checks
bpsa audit https://example.com --no-privacy --no-tls
```

### Exit codes

| Code | Meaning |
|------|---------|
| `0`  | No critical findings |
| `1`  | Critical findings detected (use in CI/CD) |

## 🌐 Web Application

```bash
cd packages/webapp
npm install
npm run dev
# Open http://localhost:3000
```

## 🧩 Browser Extension

1. Open Chrome/Edge and navigate to `chrome://extensions`
2. Enable **Developer mode**
3. Click **Load unpacked**
4. Select the `packages/extension/public` folder

The extension analyses the current tab in real time — no data leaves your browser.

## 🧪 Running Tests

```bash
# Run all tests
npm test

# Run core engine tests with coverage
cd packages/core
npm test -- --coverage
```

## 🔒 Security

Security is the highest priority in this project. For vulnerability disclosures, see [SECURITY.md](SECURITY.md).

### Security measures implemented

- **SSRF protection** – URL validator blocks private/internal IP ranges before any HTTP request
- **No secrets in code** – Environment variables and secrets are never committed; Gitleaks enforces this
- **CSP on extension** – The browser extension applies `script-src 'self'` CSP on extension pages
- **Minimal extension permissions** – Only `activeTab`, `storage`, and `webRequest` are requested
- **Dependabot** – Automated weekly dependency updates
- **CodeQL** – Static analysis with `security-extended` query pack on every push
- **Trivy** – Container and filesystem vulnerability scanning
- **npm audit** – Runs on every CI build
- **No external data transmission** – All audit logic runs locally; no telemetry

## 📁 Project Structure

```
browser-privacy-security-auditor/
├── packages/
│   ├── core/              # Shared audit engine (TypeScript)
│   │   ├── src/
│   │   │   ├── index.ts         # Main orchestrator
│   │   │   ├── urlValidator.ts  # SSRF protection
│   │   │   ├── headerAuditor.ts # HTTP header analysis
│   │   │   ├── cspAuditor.ts    # CSP parsing & grading
│   │   │   ├── cookieAuditor.ts # Cookie attribute checks
│   │   │   ├── privacyAuditor.ts# Tracker & fingerprint detection
│   │   │   ├── scoreCalculator.ts
│   │   │   └── types.ts
│   │   └── tests/
│   ├── cli/               # CLI tool (Commander.js)
│   ├── extension/         # Manifest V3 browser extension
│   │   └── public/        # Load this folder in Chrome
│   └── webapp/            # React dashboard (Vite)
├── .github/
│   ├── workflows/         # CI, Security Actions
│   └── dependabot/        # Automated dependency updates
├── .gitleaks.toml         # Secret scanning config
├── SECURITY.md
├── CONTRIBUTING.md
└── README.md
```

## 🤝 Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## 📄 License

MIT – see [LICENSE](LICENSE).
