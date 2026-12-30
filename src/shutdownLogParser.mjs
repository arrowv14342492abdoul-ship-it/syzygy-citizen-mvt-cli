/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/citizen-mvt-cli v1.1.0 — Real iOS Shutdown.log Monotonic SIGTERM & Client Parser
 * Parses genuine iOS sysdiagnose `Shutdown.log` entries (`SIGTERM: <epoch>`, `Client: <path>`)
 * to detect non-monotonic timestamp regressions, anti-forensic log truncation, and persistent implants.
 */

const SUSPICIOUS_SHUTDOWN_CLIENT_PATTERNS = [
  { re: /\/private\/var\/db\/com\.apple\.xpc\.roleaccountd\.staging/i, family: 'NSO Pegasus (Shutdown.log Staging Client)', cves: ['CVE-2021-30860'] },
  { re: /\/private\/var\/tmp\/(?!fseventsd\b|com\.apple\.)[A-Za-z0-9._-]+/i, family: 'Suspicious /private/var/tmp Persistent Shutdown Client', cves: ['MVT-IOS-SHUTDOWN-PERSISTENCE'] },
  { re: /(?:^|\/)exec\/bh(?:\s|$)/i, family: 'NSO Pegasus Orphaned `bh` Process in Shutdown.log', cves: ['CVE-2021-30860'] },
  { re: /\/private\/var\/containers\/Bundle\/[^/\s]+\/Helper(?:\s|$)/i, family: 'Intellexa Predator Helper Client in Shutdown.log', cves: ['CVE-2023-41993'] },
];

/**
 * Parses real iOS `Shutdown.log` content and returns structured SIGTERM timeline + forensic findings.
 */
export function parseIosShutdownLog(rawText, sourceFile = null) {
  const sigterms = [];
  const clients = [];
  const nonMonotonicTransitions = [];
  const suspiciousClients = [];
  const findings = [];

  if (typeof rawText !== 'string' || rawText.length === 0) {
    return { parsedSigtermCount: 0, nonMonotonicTransitions, suspiciousClients, findings };
  }

  const lines = rawText.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (!line) continue;

    // Match real iOS Shutdown.log epoch entries: "SIGTERM: 1735000000" or "SIGTERM: 1735000000.123"
    const sigMatch = line.match(/^SIGTERM:\s*(\d{9,13}(?:\.\d+)?)/i);
    if (sigMatch) {
      const ts = Number(sigMatch[1]);
      if (Number.isFinite(ts) && ts > 1_000_000_000) {
        if (sigterms.length > 0 && ts < sigterms[sigterms.length - 1].ts) {
          nonMonotonicTransitions.push({
            lineNumber: i + 1,
            prevTs: sigterms[sigterms.length - 1].ts,
            curTs: ts,
            deltaSec: Number((ts - sigterms[sigterms.length - 1].ts).toFixed(3)),
          });
        }
        sigterms.push({ lineNumber: i + 1, ts });
      }
      continue;
    }

    // Match real iOS Shutdown.log client lines: "Client: /private/var/..." or "pid 123 (Client: ...)"
    const clientMatch = line.match(/^(?:Client:|lingering client:|pid\s+\d+\s+->)\s*(.+)$/i);
    if (clientMatch) {
      const clientPath = clientMatch[1].trim();
      clients.push({ lineNumber: i + 1, path: clientPath });
      for (const spec of SUSPICIOUS_SHUTDOWN_CLIENT_PATTERNS) {
        if (spec.re.test(clientPath)) {
          suspiciousClients.push({ lineNumber: i + 1, path: clientPath, family: spec.family, cves: spec.cves });
        }
      }
    }
  }

  if (nonMonotonicTransitions.length > 0) {
    const first = nonMonotonicTransitions[0];
    findings.push({
      id: 'REAL-IOS-SHUTDOWN-NON-MONOTONIC-SIGTERM',
      platform: 'ios',
      category: 'ANTI_FORENSIC',
      severity: 'CRITICAL',
      threatFamily: 'iOS Shutdown.log Non-Monotonic SIGTERM Regression / Overwrite',
      cves: ['IOS-SHUTDOWNLOG-REGRESSION'],
      matchedIndicator: `SIGTERM ${first.prevTs} -> ${first.curTs} (delta ${first.deltaSec}s at line ${first.lineNumber})`,
      explanation: `Detected ${nonMonotonicTransitions.length} backwards SIGTERM timestamp regression(s) in iOS Shutdown.log, indicating clock tampering or anti-forensic log truncation/overwrite.`,
      requiresSilentShelter: false,
      ...(sourceFile ? { sourceFile } : {}),
    });
  }

  for (const sc of suspiciousClients) {
    findings.push({
      id: `REAL-IOS-SHUTDOWN-CLIENT-${sc.lineNumber}`,
      platform: 'ios',
      category: 'MERCENARY_SPYWARE',
      severity: 'CRITICAL',
      threatFamily: sc.family,
      cves: sc.cves,
      matchedIndicator: sc.path,
      explanation: `Suspicious persistence binary "${sc.path}" lingered across iOS reboot barrier in Shutdown.log (line ${sc.lineNumber}).`,
      requiresSilentShelter: false,
      ...(sourceFile ? { sourceFile } : {}),
    });
  }

  return {
    parsedSigtermCount: sigterms.length,
    parsedClientCount: clients.length,
    nonMonotonicTransitions,
    suspiciousClients,
    findings,
  };
}
