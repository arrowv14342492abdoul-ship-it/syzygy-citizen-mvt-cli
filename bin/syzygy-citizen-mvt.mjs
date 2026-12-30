#!/usr/bin/env node
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/citizen-mvt-cli — Zero-Dependency Node 22 ESM Command-Line Interface
 * 100% Offline · Zero Telemetry · Strictly Lawful Victim-Consented Defense.
 */

import fs from 'node:fs';
import {
  ANDROID_STALKERWARE_SIGNATURES,
  analyzeCitizenExport,
  analyzeCitizenExportFile,
  generateOfflineStatutoryNotice,
} from '../src/verifier.mjs';
import {
  resolveSyzygyLicense,
  verifySyzygyLicenseOffline,
  formatCiAttestationBadge,
  emitProUpgradeCta,
} from './_syzygyLicenseClient.mjs';

function printHelp() {
  console.log(`
@syzygy-pqc/citizen-mvt-cli v1.0.0 — Free Open-Core Offline Citizen MVT & Stalkerware Verifier
100% Offline · Zero Telemetry · Strictly Lawful Victim-Consented Defense
Standalone EU Entity: Syzygy Holdings B.V. | Standalone US Entity: Syzygy Defense, Inc.

USAGE:
  syzygy-citizen-mvt scan <filePath> [--platform auto|ios|android] [--json] [--license <file.syzygy-lic.json>]
  syzygy-citizen-mvt notice --jurisdiction <us|eu> [--name "..."] [--platform "..."] [--url "..."] [--json]
  syzygy-citizen-mvt selftest | self-test
  syzygy-citizen-mvt --help
`);
}

function formatHumanReport(report) {
  const lines = [];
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

function getArgValue(args, flag) {
  const idx = args.indexOf(flag);
  if (idx >= 0 && idx + 1 < args.length) {
    return args[idx + 1];
  }
  return undefined;
}

function runSelfTest() {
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

export function main(argv = process.argv.slice(2)) {
  if (argv.length === 0 || argv.includes('--help') || argv.includes('-h')) {
    printHelp();
    return 0;
  }

  const command = argv[0];
  const asJson = argv.includes('--json');
  const quiet = argv.includes('--quiet');

  const lic = resolveSyzygyLicense(argv);
  if (lic.present && lic.certificate) {
    const verdict = verifySyzygyLicenseOffline(lic.certificate, { crlObj: lic.crl });
    const badge = formatCiAttestationBadge(verdict);
    if (badge && !asJson && !quiet) process.stderr.write(`${badge}\n`);
  }

  if (command === 'self-test' || command === 'selftest') {
    return runSelfTest();
  }

  if (command === 'version' || command === '--version') {
    console.log('@syzygy-pqc/citizen-mvt-cli@1.0.0');
    return 0;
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
    const platformHint = getArgValue(argv, '--platform') ?? 'auto';
    const report = analyzeCitizenExportFile(targetFile, platformHint);
    if (asJson) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(formatHumanReport(report));
    }
    const code = report.findingsCount > 0 ? 1 : 0;
    emitProUpgradeCta({ pkgSlug: 'citizen-mvt-cli', starterSkuId: 'syzygy-sentinel-uhnw', quiet, jsonMode: asJson, exitCode: code });
    return code;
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
  (process.argv[1].endsWith('syzygy-citizen-mvt.mjs') || process.argv[1].endsWith('syzygy-citizen-mvt'));

if (isDirectExecution) {
  process.exit(main());
}
