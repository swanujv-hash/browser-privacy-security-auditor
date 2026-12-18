# Contributing to BPSA

Thank you for your interest in contributing to Browser Privacy and Security Auditor!

## Getting Started

1. **Fork** the repository
2. **Clone** your fork: `git clone https://github.com/YOUR_USERNAME/browser-privacy-security-auditor.git`
3. **Install dependencies**: `npm install`
4. **Create a branch**: `git checkout -b feature/my-feature`

## Development Setup

```bash
# Install all dependencies (monorepo)
npm install

# Build all packages
npm run build

# Run tests
npm test

# Start the web app
cd packages/webapp && npm run dev

# Run the CLI from source
cd packages/cli && npx ts-node src/index.ts audit https://example.com
```

## Project Structure

```
packages/core    – Shared audit engine (edit this to add new checks)
packages/cli     – CLI tool
packages/extension – Browser extension (Manifest V3)
packages/webapp  – React web application
```

## Adding a New Security Check

1. Add types to `packages/core/src/types.ts` if needed
2. Create a new auditor in `packages/core/src/yourAuditor.ts`
3. Import and call it in `packages/core/src/index.ts`
4. Add tests in `packages/core/tests/`
5. Update `README.md` with the new check

## Code Standards

- **TypeScript strict mode** – All new code must pass `tsc --strict`
- **No hardcoded secrets** – Never commit API keys, tokens, or passwords
- **No `eval()` or `innerHTML`** – Use `textContent` or explicit sanitisation
- **SSRF safety** – All URLs must be validated via `validateAuditUrl()` before fetching
- **Test coverage** – New code should include unit tests
- **ESLint** – Code must pass the existing ESLint config

## Security Guidelines

**Security is the highest priority.** Before submitting a PR:

- [ ] No secrets, keys, or tokens in the code
- [ ] User input is validated/sanitised
- [ ] No new unsafe browser extension permissions
- [ ] No external data transmission added
- [ ] Run `npm audit` and ensure no new vulnerabilities

## Pull Request Process

1. Ensure all tests pass: `npm test`
2. Ensure linting passes: `npm run lint`
3. Update `README.md` if you've added new functionality
4. Add a clear PR description explaining what and why
5. Reference any related issues

## Reporting Security Issues

**Do not create public issues for security vulnerabilities.** See [SECURITY.md](SECURITY.md).

## Code of Conduct

Be respectful, constructive, and inclusive. We follow the [Contributor Covenant](https://www.contributor-covenant.org/).

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
