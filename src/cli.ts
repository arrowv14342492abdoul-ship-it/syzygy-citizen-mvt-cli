#!/usr/bin/env node
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/citizen-mvt-cli — Command-Line Interface
 * 100% Offline Zero-Telemetry Citizen Mobile Forensic & Stalkerware Verifier.
 */

import fs from 'node:fs';
import {
  ANDROID_STALKERWARE_SIGNATURES,
  analyzeCitizenExport,
  analyzeCitizenExportFile,
  generateOfflineStatutoryNotice,
  type CitizenPlatformHint,
  type CitizenVerificationReport,
} from './verifier.ts';

function printHelp(): void {
  console.log(`
@syzygy-pqc/citizen-mvt-cli v1.0.0 — Free Open-Core Offline Citizen MVT & Stalkerware Verifier
100% Offline · Zero Telemetry · Strictly Lawful Victim-Consented Defense
Standalone EU Entity: Syzygy Holdings B.V. | Standalone US Entity: Syzygy Defense, Inc.

USAGE:
  syzygy-citizen-mvt scan <filePath> [--platform auto|ios|android] [--json]
  syzygy-citizen-mvt notice --jurisdiction <us|eu> [--name "..."] [--platform "..."] [--url "..."] [--json]
  syzygy-citizen-mvt self-test
  syzygy-citizen-mvt --help
`);
}

function formatHumanReport(report: CitizenVerificationReport): string {
  const lines: string[] = [];
  lines.push('================================================================================');
  lines.push('  SYZYGY CITIZEN MVT & STALKERWARE VERIFIER (100% OFFLINE · ZERO TELEMETRY)');
  lines.push('================================================================================');
  lines.push(`  Verdict          : ${report.verdict}`);
  lines.push(`  Platform         : ${report.detectedPlatform.toUpperCase()}`);
  lines.push(`  Risk Score       : ${report.riskScore} / 100 (${report.findingsCount} finding(s))`);
  lines.push(`  Evidence SHA-512 : ${report.evidenceDualDigest.sha512Hex.slice(0, 48)}...`);
  lines.push(`  Evidence SHA3    : ${report.evidenceDualDigest.sha3_512Hex.slice(0, 48)}...`);
  lines.push(`  SILENT-SHELTER   : ${report.silentShelterHold ? 'ACTIVE (AUTO-DELETE HARD-BLOCKED)' : 'Not triggered'}`);

  if (report.safetyBanner) {
    lines.push('');
    lines.push(report.safetyBanner);
  }

  if (report.findings.length > 0) {
    lines.push('');
    lines.push('  FINDINGS:');
    for (const f of report.findings) {
      lines.push(`   - [${f.severity}] ${f.threatFamily} (${f.cves.join(', ')})`);
      lines.push(`     Matched: ${f.matchedIndicator}`);
      lines.push(`     Detail : ${f.explanation}`);
    }
  }

  lines.push('');
  lines.push('  RECOMMENDED NEXT STEPS:');
  report.recommendedNextSteps.forEach((step, idx) => {
    lines.push(`   ${idx + 1}. ${step}`);
  });
  lines.push('================================================================================');
  return lines.join('\n');
}

function getArgValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx >= 0 && idx + 1 < args.length) {
    return args[idx + 1];
  }
  return undefined;
}

function runSelfTest(): number {
  const clean = analyzeCitizenExport('pid 1 -> /sbin/launchd [SIGNED_APPLE_PLATFORM_BINARY]', 'ios');
  const graphite = analyzeCitizenExport(
    'CVE-2025-55177 WhatsApp sync bypass + Paragon Graphite BIGPRETZEL PDF crash',
    'ios',
  );
  const stalkerware = analyzeCitizenExport(
    JSON.stringify({
      package: 'com.mspy.hidden',
      accessibilityServices: ['com.mspy.hidden/.KeyLoggerService'],
      deviceAdmins: ['com.mspy.hidden/.AdminReceiver'],
      userCaCerts: ['/data/misc/user/0/cacerts-added/rogue-mitm.0'],
    }),
    'android',
  );
  const usNotice = generateOfflineStatutoryNotice({ jurisdiction: 'us', subjectName: 'Test Citizen' });
  const euNotice = generateOfflineStatutoryNotice({ jurisdiction: 'eu', subjectName: 'Test Citizen' });

  const passed =
    clean.verdict === 'CLEAN_NO_INDICATORS_FOUND' &&
    graphite.verdict === 'SPYWARE_OR_TAMPER_INDICATORS_DETECTED' &&
    stalkerware.verdict === 'STALKERWARE_DETECTED_SILENT_SHELTER_HOLD' &&
    stalkerware.silentShelterHold === true &&
    stalkerware.autoDeleteBlocked === true &&
    ANDROID_STALKERWARE_SIGNATURES.length >= 33 &&
    usNotice.noticeText.includes('MAY 19, 2026') &&
    euNotice.noticeText.includes('GDPR ARTICLE 17');

  if (!passed) {
    console.error('[FAIL] @syzygy-pqc/citizen-mvt-cli self-test failed.');
    return 1;
  }

  console.log(
    `[PASS] @syzygy-pqc/citizen-mvt-cli offline self-test OK (${ANDROID_STALKERWARE_SIGNATURES.length} stalkerware families, SILENT-SHELTER guard, US S.146 & EU GDPR/DSA notices verified).`,
  );
  return 0;
}

export function main(argv: string[] = process.argv.slice(2)): number {
  if (argv.length === 0 || argv.includes('--help') || argv.includes('-h')) {
    printHelp();
    return 0;
  }

  const command = argv[0];
  const asJson = argv.includes('--json');

  if (command === 'self-test') {
    return runSelfTest();
  }

  if (command === 'scan') {
    const targetFile = argv[1];
    if (!targetFile || targetFile.startsWith('--')) {
      console.error('Error: `scan` requires a local file path (e.g., `scan ./shutdown.log`).');
      return 2;
    }
    if (!fs.existsSync(targetFile)) {
      console.error(`Error: File not found: ${targetFile}`);
      return 2;
    }
    const platformHint = (getArgValue(argv, '--platform') ?? 'auto') as CitizenPlatformHint;
    const report = analyzeCitizenExportFile(targetFile, platformHint);
    if (asJson) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(formatHumanReport(report));
    }
    return report.findingsCount > 0 ? 1 : 0;
  }

  if (command === 'notice') {
    const jurRaw = (getArgValue(argv, '--jurisdiction') ?? 'us').toLowerCase();
    if (jurRaw !== 'us' && jurRaw !== 'eu') {
      console.error('Error: `--jurisdiction` must be `us` or `eu`.');
      return 2;
    }
    const urlVal = getArgValue(argv, '--url');
    const notice = generateOfflineStatutoryNotice({
      jurisdiction: jurRaw,
      subjectName: getArgValue(argv, '--name'),
      targetPlatformOrBroker: getArgValue(argv, '--platform'),
      offendingUrlsOrIdentifiers: urlVal ? [urlVal] : undefined,
      pdqHashHex: getArgValue(argv, '--pdq'),
    });
    if (asJson) {
      console.log(JSON.stringify(notice, null, 2));
    } else {
      console.log(notice.noticeText);
    }
    return 0;
  }

  console.error(`Unknown command: ${command}`);
  printHelp();
  return 2;
}

const isDirectExecution =
  typeof process !== 'undefined' &&
  Array.isArray(process.argv) &&
  process.argv[1] &&
  (process.argv[1].endsWith('cli.ts') || process.argv[1].endsWith('cli.js'));

if (isDirectExecution) {
  process.exit(main());
}
