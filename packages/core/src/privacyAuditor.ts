/**
 * Privacy Auditor – Detects trackers, fingerprinting scripts, and third-party requests.
 */

import type { AuditFinding, PrivacyAnalysis } from './types.js';

// Known tracker domains (subset of disconnect.me list)
const KNOWN_TRACKERS = [
  'google-analytics.com',
  'googletagmanager.com',
  'doubleclick.net',
  'facebook.com',
  'connect.facebook.net',
  'analytics.twitter.com',
  'ads.twitter.com',
  'hotjar.com',
  'mixpanel.com',
  'segment.com',
  'amplitude.com',
  'fullstory.com',
  'logrocket.com',
  'heap.io',
  'optimizely.com',
  'quantserve.com',
  'scorecardresearch.com',
  'chartbeat.com',
  'newrelic.com',
  'adsrvr.org',
  'rubiconproject.com',
  'pubmatic.com',
  'openx.net',
  'criteo.com',
];

// Fingerprinting script indicators
const FINGERPRINTING_PATTERNS = [
  'fingerprint',
  'fingerprintjs',
  'clientjs',
  'canvas-fingerprint',
  'device-fingerprint',
  'browser-detect',
];

export function analysePrivacy(
  pageHostname: string,
  resourceUrls: string[]
): { analysis: PrivacyAnalysis; findings: AuditFinding[] } {
  const trackers: string[] = [];
  const fingerprintingDetected: string[] = [];
  const findings: AuditFinding[] = [];
  let thirdPartyCount = 0;

  for (const resourceUrl of resourceUrls) {
    let hostname: string;
    try {
      hostname = new URL(resourceUrl).hostname.toLowerCase();
    } catch {
      continue;
    }

    const isThirdParty = !hostname.endsWith(pageHostname) && hostname !== pageHostname;
    if (isThirdParty) thirdPartyCount++;

    for (const tracker of KNOWN_TRACKERS) {
      if (hostname.endsWith(tracker) || hostname === tracker) {
        if (!trackers.includes(tracker)) {
          trackers.push(tracker);
          findings.push({
            id: `tracker-${tracker.replace(/\./g, '-')}`,
            category: 'tracker',
            severity: 'medium',
            title: `Tracker detected: ${tracker}`,
            description: `The page loads resources from known tracker ${tracker}.`,
            recommendation: 'Evaluate whether this tracker is necessary. Consider privacy-preserving alternatives.',
            evidence: resourceUrl.substring(0, 200),
            reference: 'https://disconnect.me/trackerprotection',
          });
        }
      }
    }

    for (const pattern of FINGERPRINTING_PATTERNS) {
      if (resourceUrl.toLowerCase().includes(pattern)) {
        if (!fingerprintingDetected.includes(pattern)) {
          fingerprintingDetected.push(pattern);
          findings.push({
            id: `fingerprint-${pattern}`,
            category: 'fingerprinting',
            severity: 'high',
            title: `Potential fingerprinting script: ${pattern}`,
            description: `A resource URL matches a known browser fingerprinting pattern.`,
            recommendation: 'Review this script. If fingerprinting is used, disclose it in your privacy policy.',
            evidence: resourceUrl.substring(0, 200),
          });
        }
      }
    }
  }

  if (thirdPartyCount > 10) {
    findings.push({
      id: 'privacy-many-third-party',
      category: 'privacy',
      severity: 'medium',
      title: `Excessive third-party requests (${thirdPartyCount})`,
      description: 'A high number of third-party requests increases the attack surface and privacy exposure.',
      recommendation: 'Audit all third-party dependencies and remove unnecessary ones.',
    });
  }

  return {
    analysis: {
      trackers,
      fingerprinting: fingerprintingDetected,
      thirdPartyRequests: thirdPartyCount,
      cookieCount: 0,
    },
    findings,
  };
}
