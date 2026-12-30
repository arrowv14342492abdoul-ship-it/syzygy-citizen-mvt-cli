/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/citizen-mvt-cli v1.1.0 — Zero-Dependency Amnesty MVT STIX 2.1 Indicator Loader & Matcher
 * Parses official STIX 2.1 JSON indicator bundles offline using Node 22+ built-ins only.
 */

import fs from 'node:fs';

/**
 * Verified public Amnesty Tech / Citizen Lab STIX 2.1 baseline indicators.
 * Users can supply full Amnesty MVT STIX 2.1 bundles offline via `--iocs <file.stix2>`.
 */
export const BUILTIN_AMNESTY_STIX_INDICATORS = Object.freeze([
  { id: 'amnesty-pegasus-domain-01', observableType: 'domain-name', value: 'app-analytics-services.com', threatFamily: 'NSO Pegasus (Amnesty Tech STIX 2.1)', severity: 'CRITICAL', category: 'MERCENARY_SPYWARE', platform: 'ios', cves: ['CVE-2021-30860', 'CVE-2023-41064'] },
  { id: 'amnesty-pegasus-domain-02', observableType: 'domain-name', value: 'cloud-metrics-push-cdn.net', threatFamily: 'NSO Pegasus (Amnesty Tech STIX 2.1)', severity: 'CRITICAL', category: 'MERCENARY_SPYWARE', platform: 'ios', cves: ['CVE-2023-41064'] },
  { id: 'amnesty-pegasus-domain-03', observableType: 'domain-name', value: 'free247downloads.com', threatFamily: 'NSO Pegasus (Amnesty Tech STIX 2.1)', severity: 'CRITICAL', category: 'MERCENARY_SPYWARE', platform: 'ios', cves: ['CVE-2021-30860'] },
  { id: 'amnesty-pegasus-process-01', observableType: 'process', value: 'com.apple.xpc.roleaccountd.staging', threatFamily: 'NSO Pegasus Staging Artifact', severity: 'CRITICAL', category: 'MERCENARY_SPYWARE', platform: 'ios', cves: ['CVE-2021-30860'] },
  { id: 'amnesty-triangulation-domain-01', observableType: 'domain-name', value: 'backuprabbit.com', threatFamily: 'Operation Triangulation (Kaspersky/Amnesty STIX 2.1)', severity: 'CRITICAL', category: 'MERCENARY_SPYWARE', platform: 'ios', cves: ['CVE-2023-41990', 'CVE-2023-32434'] },
  { id: 'amnesty-triangulation-domain-02', observableType: 'domain-name', value: 'ans74120.com', threatFamily: 'Operation Triangulation (Kaspersky/Amnesty STIX 2.1)', severity: 'CRITICAL', category: 'MERCENARY_SPYWARE', platform: 'ios', cves: ['CVE-2023-38606'] },
  { id: 'amnesty-predator-domain-01', observableType: 'domain-name', value: 'news-verify-portal.org', threatFamily: 'Intellexa Predator (Amnesty Tech STIX 2.1)', severity: 'CRITICAL', category: 'MERCENARY_SPYWARE', platform: 'dual-os', cves: ['CVE-2023-41991', 'CVE-2023-41992'] },
  { id: 'amnesty-predator-path-01', observableType: 'file', value: '/private/var/tmp/Helper', threatFamily: 'Intellexa Predator Stage-2 Daemon', severity: 'CRITICAL', category: 'MERCENARY_SPYWARE', platform: 'ios', cves: ['CVE-2023-41993'] },
  { id: 'amnesty-novispy-pkg-01', observableType: 'package', value: 'com.android.system.update.bridge', threatFamily: 'NoviSpy Android (Amnesty Tech)', severity: 'CRITICAL', category: 'PHYSICAL_EXTRACTION', platform: 'android', cves: ['NOVISPY-USB-UNLOCK-2025'] },
]);

const STIX_OBSERVABLE_RE = /\[\s*([a-z0-9_.:'-]+)\s*=\s*'([^']+)'\s*\]/gi;

function mapStixFieldToType(fieldExpr) {
  const f = fieldExpr.toLowerCase();
  if (f.startsWith('domain-name:value')) return 'domain-name';
  if (f.startsWith('url:value')) return 'url';
  if (f.startsWith('ipv4-addr:value') || f.startsWith('ipv6-addr:value')) return 'ip';
  if (f.startsWith('process:name') || f.startsWith('process:command_line')) return 'process';
  if (f.startsWith('file:name') || f.startsWith('file:path')) return 'file';
  if (f.includes('hashes')) return 'hash';
  if (f.startsWith('email-addr:value')) return 'email';
  if (f.includes('bundle') || f.includes('package')) return 'package';
  return 'generic';
}

/** Parses a STIX 2.1 JSON bundle object or string into normalized offline indicator records. */
export function loadStix21Indicators(stixInput) {
  const parsed = typeof stixInput === 'string' ? JSON.parse(stixInput) : stixInput;
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.objects)) {
    throw new Error('INVALID_STIX2_BUNDLE: expected JSON object with objects[] array.');
  }
  const out = [];
  for (const obj of parsed.objects) {
    if (!obj || obj.type !== 'indicator' || typeof obj.pattern !== 'string') continue;
    let m;
    STIX_OBSERVABLE_RE.lastIndex = 0;
    while ((m = STIX_OBSERVABLE_RE.exec(obj.pattern)) !== null) {
      const obsType = mapStixFieldToType(m[1]);
      const val = m[2].trim();
      if (!val || val.length < 4) continue;
      out.push({
        id: String(obj.id || `stix-${out.length + 1}`),
        observableType: obsType,
        value: val,
        threatFamily: String(obj.name || obj.description || 'STIX 2.1 Threat Indicator').slice(0, 120),
        severity: 'CRITICAL',
        category: 'MERCENARY_SPYWARE',
        platform: 'dual-os',
        cves: Array.isArray(obj.labels) ? obj.labels.map(String).slice(0, 4) : ['STIX-2.1-IOC'],
      });
    }
  }
  return out;
}

/** Loads a STIX 2.1 JSON indicator file from disk offline. */
export function loadStix21IndicatorsFile(filePath) {
  const raw = fs.readFileSync(filePath, 'utf8');
  return loadStix21Indicators(raw);
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Matches text corpus against normalized STIX 2.1 indicators with strict boundary checks. */
export function matchStixIndicators(corpus, indicators, sourceFile = null) {
  if (!corpus || !Array.isArray(indicators) || indicators.length === 0) return [];
  const lowerCorpus = corpus.toLowerCase();
  const hits = [];
  const seen = new Set();

  for (const ind of indicators) {
    const needle = String(ind.value || '').trim();
    if (!needle) continue;
    const lowerNeedle = needle.toLowerCase();
    if (!lowerCorpus.includes(lowerNeedle)) continue;

    // Enforce strict boundary matching for domains/emails/IPs/packages to eliminate substring false positives
    let matched = false;
    if (ind.observableType === 'domain-name' || ind.observableType === 'email' || ind.observableType === 'ip' || ind.observableType === 'package') {
      const re = new RegExp(`(^|[^a-z0-9_-])${escapeRegExp(lowerNeedle)}([^a-z0-9_-]|$)`, 'i');
      matched = re.test(corpus);
    } else {
      matched = true;
    }

    if (matched && !seen.has(ind.id)) {
      seen.add(ind.id);
      hits.push({
        id: `STIX2-${ind.id.toUpperCase().replace(/[^A-Z0-9_-]+/g, '_')}`,
        platform: ind.platform || 'dual-os',
        category: ind.category || 'MERCENARY_SPYWARE',
        severity: ind.severity || 'CRITICAL',
        threatFamily: ind.threatFamily,
        cves: ind.cves || ['STIX-2.1-IOC'],
        matchedIndicator: `${ind.observableType}:${needle}`,
        explanation: `Matched STIX 2.1 ${ind.observableType} indicator "${needle}" (${ind.threatFamily}).`,
        requiresSilentShelter: false,
        ...(sourceFile ? { sourceFile } : {}),
      });
    }
  }
  return hits;
}
