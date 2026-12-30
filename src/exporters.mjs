/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/citizen-mvt-cli v1.1.0 — OASIS SARIF 2.1.0 & CycloneDX 1.6 CBOM Exporters
 */

export const PACKAGE_NAME = '@syzygy-pqc/citizen-mvt-cli';
export const PACKAGE_VERSION = '1.1.0';

/** Emits OASIS SARIF 2.1.0 report (§3.20.14 compliant, executionSuccessful: true). */
export function buildSarifReport(report, targetUri = 'mobile-export') {
  const toLevel = (sev) => (sev === 'CRITICAL' || sev === 'HIGH' ? 'error' : sev === 'MEDIUM' ? 'warning' : 'note');
  const uniqueRules = new Map();
  for (const f of report.findings || []) {
    if (!uniqueRules.has(f.id)) {
      uniqueRules.set(f.id, {
        id: f.id,
        name: f.threatFamily,
        shortDescription: { text: `${f.id}: ${f.threatFamily}` },
        fullDescription: { text: f.explanation },
        defaultConfiguration: { level: toLevel(f.severity) },
        properties: { category: f.category, platform: f.platform, severity: f.severity },
      });
    }
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            informationUri: 'https://syzygy-pqc.eu/?dealroom=commercial&pkg=citizen-mvt-cli',
            rules: Array.from(uniqueRules.values()),
          },
        },
        invocations: [{ executionSuccessful: true }],
        results: (report.findings || []).map((f) => ({
          ruleId: f.id,
          level: toLevel(f.severity),
          message: { text: `[${f.threatFamily}] ${f.explanation} (matched: ${f.matchedIndicator})` },
          locations: [{ physicalLocation: { artifactLocation: { uri: f.sourceFile || targetUri } } }],
        })),
      },
    ],
  };
}

/** Emits truthful OWASP CycloneDX 1.6 CBOM describing the offline forensic digest primitives used. */
export function buildCycloneDxCbom(report) {
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    metadata: {
      timestamp: report.analyzedAtIso || new Date().toISOString(),
      tools: {
        components: [
          { type: 'application', name: PACKAGE_NAME, version: PACKAGE_VERSION, licenses: [{ license: { id: 'Apache-2.0' } }] },
        ],
      },
    },
    components: [
      {
        type: 'cryptographic-asset',
        name: 'SHA-512',
        cryptoProperties: {
          assetType: 'algorithm',
          oid: '2.16.840.1.101.3.4.2.3',
          algorithmProperties: { primitive: 'hash', classicalSecurityLevel: 256, cryptoFunctions: ['digest'] },
        },
        properties: [{ name: 'syzygy:evidenceDigestHex', value: String(report.evidenceDualDigest?.sha512Hex || '') }],
      },
      {
        type: 'cryptographic-asset',
        name: 'SHA3-512',
        cryptoProperties: {
          assetType: 'algorithm',
          oid: '2.16.840.1.101.3.4.2.10',
          algorithmProperties: { primitive: 'hash', classicalSecurityLevel: 256, cryptoFunctions: ['digest'] },
        },
        properties: [{ name: 'syzygy:evidenceDigestHex', value: String(report.evidenceDualDigest?.sha3_512Hex || '') }],
      },
    ],
  };
}
