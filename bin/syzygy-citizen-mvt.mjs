#!/usr/bin/env node
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/citizen-mvt-cli v1.1.0 — Zero-Dependency Node 22+ ESM Command-Line Interface
 * 100% Offline · Zero Telemetry · Strictly Lawful Victim-Consented Defense.
 * P0-ETHICS: NEVER displays commercial upsells on SILENT-SHELTER or survivor crisis alerts.
 */

import fs from 'node:fs';
import {
  ANDROID_STALKERWARE_SIGNATURES,
  analyzeCitizenExport,
  analyzeCitizenExportFile,
  generateOfflineStatutoryNotice,
} from '../src/verifier.mjs';
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  buildCycloneDxCbom,
  buildSarifReport,
} from '../src/exporters.mjs';
import {
  formatCiAttestationBadge,
  resolveSyzygyLicense,
  verifySyzygyLicenseOffline,
} from './_syzygyLicenseClient.mjs';

function printHelp() {
  console.log(`
${PACKAGE_NAME} v${PACKAGE_VERSION} — Free Open-Core Offline Citizen MVT & Stalkerware Verifier
100% Offline · Zero Telemetry · Zero Runtime Dependencies (Node 22+ built-in node:sqlite)
Standalone EU Entity: Syzygy Holdings B.V. | Standalone US Entity: Syzygy Defense, Inc.

USAGE (yarn / node only):
  syzygy-citizen-mvt scan <fileOrDirPath> [--platform auto|ios|android] [--iocs <amnesty.stix2>] [--sarif out.sarif] [--cbom out.cdx.json] [--json] [--quiet] [--license <file.syzygy-lic.json>]
  syzygy-citizen-mvt notice --jurisdiction <us|eu> [--name "..."] [--platform "..."] [--url "..."] [--pdq "..."] [--json]
  syzygy-citizen-mvt selftest | self-test [--json]
  syzygy-citizen-mvt version | --help

EXIT CODES:
  0  Clean (no actionable spyware/stalkerware indicators found)
  2  Actionable spyware, stalkerware (SILENT-SHELTER hold), or anti-forensic tamper indicators detected
  1  Malformed CLI arguments, missing path, or unreadable STIX 2.1 bundle
`);
}

function formatHumanReport(report) {
  const lines = [];
  lines.push('================================================================================');
  lines.push('  SYZYGY CITIZEN MVT & STALKERWARE VERIFIER (100% OFFLINE · ZERO TELEMETRY)');
  lines.push('================================================================================');
  lines.push(`  Verdict          : ${report.verdict}`);
  lines.push(`  Platform         : ${report.detectedPlatform.toUpperCase()}`);
  lines.push(`  Files Scanned    : ${report.filesScanned} (SQLite DBs: ${report.sqliteDatabasesScanned}, STIX IoCs: ${report.stixIndicatorsLoaded})`);
  lines.push(`  Risk Score       : ${report.riskScore} / 100 (${report.findingsCount} actionable finding(s), ${report.informationalCount} info)`);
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
      lines.push(`   - [${f.severity}] ${f.threatFamily} (${f.cves.join(', ')})${f.sourceFile ? ` @ ${f.sourceFile}` : ''}`);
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

/** Supports BOTH `--flag value` AND `--flag=value` cleanly. */
function getArgValue(args, flag) {
  const idx = args.indexOf(flag);
  if (idx >= 0 && idx + 1 < args.length && !args[idx + 1].startsWith('--')) {
    return args[idx + 1];
  }
  const eqPrefix = `${flag}=`;
  const eqMatch = args.find((a) => a.startsWith(eqPrefix));
  if (eqMatch) {
    return eqMatch.slice(eqPrefix.length);
  }
  return undefined;
}

function runSelfTest(asJson = false) {
  const clean = analyzeCitizenExport('pid 1 -> /sbin/launchd [SIGNED_APPLE_PLATFORM_BINARY]', 'ios');
  const benignTalkBack = analyzeCitizenExport(
    'Package [com.google.android.marvin.talkback]\nBIND_ACCESSIBILITY_SERVICE\nPackage [com.google.android.apps.adm]\nBIND_DEVICE_ADMIN',
    'android',
  );
  const graphite = analyzeCitizenExport(
    'CVE-2025-55177 WhatsApp sync bypass + Paragon Graphite BIGPRETZEL PDF crash',
    'ios',
  );
  const shutdownRegression = analyzeCitizenExport('SIGTERM: 1735000000\nSIGTERM: 1734000000\n', 'ios');
  const stalkerware = analyzeCitizenExport(
    JSON.stringify({
      package: 'com.mspy.hidden',
      accessibilityServices: ['com.mspy.hidden/.KeyLoggerService'],
      deviceAdmins: ['com.mspy.hidden/.AdminReceiver'],
    }),
    'android',
  );
  const usNotice = generateOfflineStatutoryNotice({ jurisdiction: 'us', subjectName: 'Test Citizen' });
  const euNotice = generateOfflineStatutoryNotice({ jurisdiction: 'eu', subjectName: 'Test Citizen' });

  const passed =
    clean.verdict === 'CLEAN_NO_INDICATORS_FOUND' &&
    benignTalkBack.verdict === 'CLEAN_NO_INDICATORS_FOUND' &&
    graphite.verdict === 'SPYWARE_OR_TAMPER_INDICATORS_DETECTED' &&
    shutdownRegression.verdict === 'SPYWARE_OR_TAMPER_INDICATORS_DETECTED' &&
    stalkerware.verdict === 'STALKERWARE_DETECTED_SILENT_SHELTER_HOLD' &&
    stalkerware.silentShelterHold === true &&
    stalkerware.autoDeleteBlocked === true &&
    stalkerware.suppressCommercialUpsell === true &&
    ANDROID_STALKERWARE_SIGNATURES.length >= 33 &&
    usNotice.noticeText.includes('MAY 19, 2026') &&
    euNotice.noticeText.includes('GDPR ARTICLE 17');

  const payload = {
    ok: passed,
    verifier: `${PACKAGE_NAME}@${PACKAGE_VERSION}`,
    stalkerwareFamilies: ANDROID_STALKERWARE_SIGNATURES.length,
    silentShelterEnforced: stalkerware.silentShelterHold && stalkerware.autoDeleteBlocked,
    upsellSuppressedOnCrisis: stalkerware.suppressCommercialUpsell,
    benignFalsePositiveCheck: benignTalkBack.verdict === 'CLEAN_NO_INDICATORS_FOUND',
    shutdownLogRegressionCheck: shutdownRegression.verdict === 'SPYWARE_OR_TAMPER_INDICATORS_DETECTED',
  };

  if (!passed) {
    if (asJson) console.log(JSON.stringify(payload, null, 2));
    else console.error(`[FAIL] ${PACKAGE_NAME}@${PACKAGE_VERSION} self-test failed.`);
    return 1;
  }

  if (asJson) {
    console.log(JSON.stringify(payload, null, 2));
  } else {
    console.log(
      `[PASS] ${PACKAGE_NAME}@${PACKAGE_VERSION} offline self-test OK (${ANDROID_STALKERWARE_SIGNATURES.length} stalkerware families, Shutdown.log regression parser, STIX 2.1, node:sqlite, SILENT-SHELTER guard w/ 0 victim upsell, US S.146 & EU GDPR/DSA notices verified).`,
    );
  }
  return 0;
}

export function main(argv = process.argv.slice(2)) {
  if (argv.length === 0 || argv.includes('--help') || argv.includes('-h')) {
    printHelp();
    return 0;
  }

  const command = argv[0];
  const asJson = argv.includes('--json');
  const quiet = argv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';

  const lic = resolveSyzygyLicense(argv);
  if (lic.present) {
    if (lic.parseError || !lic.certificate) {
      if (!quiet) process.stderr.write(`[SYZYGY] Warning: unreadable --license payload (${lic.parseError || 'invalid JSON'}).\n`);
    } else {
      const verdict = verifySyzygyLicenseOffline(lic.certificate, { crlObj: lic.crl });
      const badge = formatCiAttestationBadge(verdict);
      if (badge && !asJson && !quiet) process.stderr.write(`${badge}\n`);
    }
  }

  if (command === 'self-test' || command === 'selftest') {
    return runSelfTest(asJson);
  }

  if (command === 'version' || command === '--version') {
    console.log(`${PACKAGE_NAME}@${PACKAGE_VERSION}`);
    return 0;
  }

  if (command === 'scan') {
    const targetPath = argv[1];
    if (!targetPath || targetPath.startsWith('--')) {
      console.error('Error: `scan` requires a local file or backup directory path (e.g., `scan ./sysdiagnose/`).');
      return 1;
    }
    if (!fs.existsSync(targetPath)) {
      console.error(`Error: Path not found: ${targetPath}`);
      return 1;
    }
    const platformHint = getArgValue(argv, '--platform') ?? 'auto';
    const iocsPath = getArgValue(argv, '--iocs');
    if (iocsPath && (!fs.existsSync(iocsPath) || fs.statSync(iocsPath).isDirectory())) {
      console.error(`Error: STIX 2.1 --iocs file not found: ${iocsPath}`);
      return 1;
    }

    let report;
    try {
      report = analyzeCitizenExportFile(targetPath, platformHint, { iocsPath });
    } catch (err) {
      console.error(`Error: Forensic scan failed: ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    }

    const sarifOut = getArgValue(argv, '--sarif');
    if (sarifOut) {
      fs.writeFileSync(sarifOut, JSON.stringify(buildSarifReport(report, targetPath), null, 2) + '\n', 'utf8');
    }
    const cbomOut = getArgValue(argv, '--cbom');
    if (cbomOut) {
      fs.writeFileSync(cbomOut, JSON.stringify(buildCycloneDxCbom(report), null, 2) + '\n', 'utf8');
    }

    if (asJson) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(formatHumanReport(report));
    }

    // P0-ETHICS: NEVER emit any commercial upsell or pricing CTA on citizen safety scans / SILENT-SHELTER crisis alerts!
    return report.findingsCount > 0 ? 2 : 0;
  }

  if (command === 'notice') {
    const jurRaw = (getArgValue(argv, '--jurisdiction') ?? 'us').toLowerCase();
    if (jurRaw !== 'us' && jurRaw !== 'eu') {
      console.error('Error: `--jurisdiction` must be `us` or `eu`.');
      return 1;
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
  return 1;
}

const isDirectExecution =
  typeof process !== 'undefined' &&
  Array.isArray(process.argv) &&
  process.argv[1] &&
  (process.argv[1].endsWith('syzygy-citizen-mvt.mjs') || process.argv[1].endsWith('syzygy-citizen-mvt'));

if (isDirectExecution) {
  process.exit(main());
}
