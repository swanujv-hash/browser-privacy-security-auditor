/**
 * URL Validator – Prevents SSRF and unsafe URL scanning.
 * Only allows HTTP/HTTPS to public, non-private IP ranges.
 * Uses the globally available URL class (works in both Node.js and browsers).
 */

const BLOCKED_HOSTS = new Set([
  'localhost',
  '127.0.0.1',
  '::1',
  '0.0.0.0',
]);

// RFC-1918 / link-local / loopback ranges
const PRIVATE_IP_REGEX = /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|169\.254\.|::1$|fc00:|fd)/;

export class SSRFError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SSRFError';
  }
}

export function validateAuditUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new SSRFError(`Invalid URL: ${rawUrl}`);
  }

  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new SSRFError(`Unsupported protocol: ${parsed.protocol}. Only http and https are allowed.`);
  }

  const host = parsed.hostname.toLowerCase();

  if (BLOCKED_HOSTS.has(host)) {
    throw new SSRFError(`Blocked host: ${host}`);
  }

  if (PRIVATE_IP_REGEX.test(host)) {
    throw new SSRFError(`Private/internal IP range blocked: ${host}`);
  }

  // Prevent port-based SSRF to common internal services
  const blockedPorts = new Set([22, 25, 110, 143, 3306, 5432, 6379, 27017]);
  const port = parsed.port ? parseInt(parsed.port, 10) : null;
  if (port && blockedPorts.has(port)) {
    throw new SSRFError(`Blocked port: ${port}`);
  }

  return parsed;
}
