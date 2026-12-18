# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 1.x     | ✅ Yes    |

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities via public GitHub issues.**

To report a vulnerability:

1. **Email**: security@example.com (replace with your actual contact)
2. **GitHub Private Vulnerability Reporting**: Use the [Security Advisory](https://github.com/YOUR_USERNAME/browser-privacy-security-auditor/security/advisories/new) feature.

Please include:
- Description of the vulnerability
- Steps to reproduce
- Potential impact assessment
- Any suggested fixes

We will acknowledge your report within **48 hours** and provide a detailed response within **7 days**.

## Security Measures

### In the codebase

| Measure | Description |
|---------|-------------|
| **SSRF Protection** | The URL validator blocks all private IP ranges (RFC 1918), localhost, `::1`, link-local, and internal service ports before any HTTP request is made. |
| **No hardcoded secrets** | No API keys, tokens, or passwords are ever stored in source code. Gitleaks enforces this on every commit. |
| **CSP on extension pages** | The browser extension enforces `script-src 'self'; object-src 'none'; base-uri 'none'` via manifest and meta tag. |
| **Minimal extension permissions** | Only `activeTab`, `storage`, and `webRequest` are declared — no broad host permissions beyond necessary. |
| **Input sanitisation** | All user-provided URLs are validated and sanitised before use. DOM output in the web app is escaped via `textContent` to prevent XSS. |
| **No external telemetry** | Zero analytics, tracking, or telemetry. All audits run locally. |
| **Dependency auditing** | `npm audit` runs on every CI build. Dependabot sends weekly PRs for outdated dependencies. |
| **CodeQL analysis** | GitHub CodeQL with `security-extended` queries runs on every push. |
| **Gitleaks** | Secret scanning runs on every push and PR to prevent credential leakage. |
| **Trivy** | Filesystem vulnerability scanning runs on a weekly schedule. |

### What we do NOT do

- We do not log, store, or transmit audit URLs.
- We do not use `eval()`, `Function()`, or dynamic code execution.
- We do not use `innerHTML` with user data — only `textContent` or explicit sanitisation.
- We do not store passwords or secrets anywhere in this repository.

## Dependency Management

Dependencies are audited with:

```bash
npm audit --audit-level=moderate
```

This command is run on every CI build. Any moderate or higher vulnerability will fail the build.

## Content Security Policy

The web application serves the following CSP headers in development:

```
Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' https:
```

For production deployments, `unsafe-inline` should be replaced with nonces.

## Responsible Disclosure

We follow a **90-day disclosure policy**. After 90 days from the initial report (or earlier if a fix is available), the vulnerability may be publicly disclosed.

We credit all reporters in our release notes unless they request to remain anonymous.
