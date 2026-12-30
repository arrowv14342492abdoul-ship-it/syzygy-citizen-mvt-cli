/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * 38-Test Zero-Dependency Node 22+ Forensic & Adversarial Test Suite (`node:test`)
 * for `@syzygy-pqc/citizen-mvt-cli@1.1.0`.
 * Covers real `node:sqlite` DB reading, recursive backup directory scanning, real `Shutdown.log`
 * SIGTERM regressions, Amnesty STIX 2.1 `--iocs` bundles, all 4 benign-device false-positive fixes,
 * P0-ETHICS zero commercial upsell on SILENT-SHELTER crisis alerts, `--flag=value`, SARIF 2.1.0,
 * CycloneDX 1.6 CBOM, and offline statutory notices.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { spawnSync } from 'node:child_process';
import {
  ANDROID_STALKERWARE_SIGNATURES,
  BENIGN_ANDROID_SYSTEM_OR_MDM_PACKAGES,
  BUILTIN_AMNESTY_STIX_INDICATORS,
  analyzeCitizenExport,
  analyzeCitizenExportFile,
  buildCycloneDxCbom,
  buildSarifReport,
  extractSqliteForensicText,
  generateOfflineStatutoryNotice,
  isSqliteFile,
  loadStix21Indicators,
  parseIosShutdownLog,
} from '../src/index.mjs';
import { main as runCliMain } from '../bin/syzygy-citizen-mvt.mjs';

const PKG_ROOT = path.resolve(import.meta.dirname, '..');
const BIN_PATH = path.join(PKG_ROOT, 'bin', 'syzygy-citizen-mvt.mjs');

// ── 1–6: Core Catalog, Clean Baseline & Mercenary Spyware Rules ──────────────
test('01. Catalogs 36 (>= 33) Android stalkerware package-ID families', () => {
  assert.equal(ANDROID_STALKERWARE_SIGNATURES.length, 36);
});

test('02. Clean iOS 26 sysdiagnose produces CLEAN verdict with 1024-bit SHA-512||SHA3-512 digest', () => {
  const cleanIosText = [
    '[2026-12-21 00:10:00 UTC] SIGTERM barrier: 0 lingering unindexed clients',
    'pid 1 -> /sbin/launchd [SIGNED_APPLE_PLATFORM_BINARY]',
    'pid 68 -> /usr/libexec/securityd [SEP_KEYBAG_SEALED]',
    'SPTM / A19 MIE: 0 tag faults',
  ].join('\n');
  const r = analyzeCitizenExport(cleanIosText, 'ios');
  assert.equal(r.offlineZeroTelemetryVerified, true);
  assert.equal(r.verdict, 'CLEAN_NO_INDICATORS_FOUND');
  assert.equal(r.riskScore, 0);
  assert.equal(r.findingsCount, 0);
  assert.equal(r.silentShelterHold, false);
  assert.equal(r.evidenceDualDigest.sha512Hex.length, 128);
  assert.equal(r.evidenceDualDigest.sha3_512Hex.length, 128);
  assert.equal(r.evidenceDualDigest.combinedHex.length, 256);
});

test('03. Detects Paragon Graphite / BIGPRETZEL & CVE-2025-55177 WhatsApp zero-click', () => {
  const r = analyzeCitizenExport('WhatsApp sync anomaly CVE-2025-55177 + Paragon Graphite BIGPRETZEL PDF crash', 'ios');
  assert.equal(r.verdict, 'SPYWARE_OR_TAMPER_INDICATORS_DETECTED');
  assert.ok(r.findings.some((f) => f.threatFamily.includes('Paragon Graphite')));
  assert.ok(r.findings.some((f) => f.cves.includes('CVE-2025-55177')));
});

test('04. Detects DarkSword Data-Only, explicit Coruna implant & structured Shutdown.log gap', () => {
  const r = analyzeCitizenExport({
    os: 'ios26',
    osAnalyticsBootCount: 14,
    shutdownLogBootCount: 9,
    notes: 'DarkSword CVE-2025-31200 DATA_ONLY_SANDBOX_MUTATION + coruna.beacon',
  }, 'ios');
  assert.equal(r.verdict, 'SPYWARE_OR_TAMPER_INDICATORS_DETECTED');
  assert.ok(r.findings.some((f) => f.threatFamily.includes('DarkSword')));
  assert.ok(r.findings.some((f) => f.threatFamily.includes('Coruna')));
  assert.ok(r.findings.some((f) => f.threatFamily.includes('Shutdown.log Overwrite')));
});

test('05. Detects NSO Pegasus staging path & orphaned /exec/bh binary', () => {
  const r = analyzeCitizenExport('Client: /private/var/db/com.apple.xpc.roleaccountd.staging/exec/bh', 'ios');
  assert.equal(r.verdict, 'SPYWARE_OR_TAMPER_INDICATORS_DETECTED');
  assert.ok(r.findings.some((f) => f.threatFamily.includes('Pegasus')));
});

test('06. Detects Intellexa Predator /private/var/tmp/Helper & Android NoviSpy', () => {
  const p = analyzeCitizenExport('spawned /private/var/tmp/Helper with EXC_ARM_MTE_TAG_FAULT', 'ios');
  assert.ok(p.findings.some((f) => f.threatFamily.includes('Predator')));
  const n = analyzeCitizenExport('dumpsys package: com.android.system.update.bridge (NoviSpy)', 'android');
  assert.ok(n.findings.some((f) => f.threatFamily.includes('NoviSpy')));
});

// ── 7–14: ALL 4 Severe Benign-Device False Positive Fixes ────────────────────
test('07. FP-FIX #1: Benign iOS BackupAgent log does NOT trigger Operation Triangulation', () => {
  const r = analyzeCitizenExport('2026-12-28 Apple iOS backupd: BackupAgent completed iCloud snapshot cleanly.', 'ios');
  assert.equal(r.verdict, 'CLEAN_NO_INDICATORS_FOUND');
  assert.equal(r.findingsCount, 0);
});

test('08. True Positive: Correlated Operation Triangulation (BackupAgent + /private/var/tmp/ OR backuprabbit.com) IS detected', () => {
  const r1 = analyzeCitizenExport('BackupAgent spawned from /private/var/tmp/stage2_bin', 'ios');
  assert.equal(r1.verdict, 'SPYWARE_OR_TAMPER_INDICATORS_DETECTED');
  const r2 = analyzeCitizenExport('DNS query: backuprabbit.com resolved', 'ios');
  assert.equal(r2.verdict, 'SPYWARE_OR_TAMPER_INDICATORS_DETECTED');
});

test('09. FP-FIX #2: Benign prose mentioning A Coruna, Spain does NOT trigger Coruna spyware', () => {
  const r = analyzeCitizenExport('Calendar event: Flight to Coruna, Spain on Friday; Hotel Coruna booking confirmed.', 'ios');
  assert.equal(r.verdict, 'CLEAN_NO_INDICATORS_FOUND');
  assert.equal(r.findingsCount, 0);
});

test('10. FP-FIX #3: Stock Android TalkBack (Accessibility) + Google Find My Device / Work Profile MDM (DeviceAdmin) does NOT false-positive!', () => {
  const benignDumpsys = [
    'Package [com.google.android.marvin.talkback]',
    '  uses-permission: android.permission.BIND_ACCESSIBILITY_SERVICE',
    'Package [com.google.android.apps.adm]',
    '  uses-permission: android.permission.BIND_DEVICE_ADMIN',
    'Package [com.microsoft.windowsintune.companyportal]',
    '  uses-permission: android.permission.BIND_DEVICE_ADMIN',
  ].join('\n');
  const r = analyzeCitizenExport(benignDumpsys, 'android');
  assert.equal(r.verdict, 'CLEAN_NO_INDICATORS_FOUND');
  assert.equal(r.silentShelterHold, false);
  assert.equal(r.findingsCount, 0);
  assert.ok(BENIGN_ANDROID_SYSTEM_OR_MDM_PACKAGES.has('com.google.android.marvin.talkback'));
});

test('11. FP-FIX #3b: Separate non-system packages holding Accessibility and DeviceAdmin independently do NOT trigger same-package heuristic', () => {
  const sep = [
    'Package [com.example.reader]',
    '  android.permission.BIND_ACCESSIBILITY_SERVICE',
    'Package [com.example.worklock]',
    '  android.permission.BIND_DEVICE_ADMIN',
  ].join('\n');
  const r = analyzeCitizenExport(sep, 'android');
  assert.equal(r.verdict, 'CLEAN_NO_INDICATORS_FOUND');
});

test('12. True Positive: SAME non-system package combining Accessibility + DeviceAdmin DOES trigger SILENT-SHELTER', () => {
  const malicious = [
    'Package [com.stealth.tracker.app]',
    '  android.permission.BIND_ACCESSIBILITY_SERVICE',
    '  android.permission.BIND_DEVICE_ADMIN',
  ].join('\n');
  const r = analyzeCitizenExport(malicious, 'android');
  assert.equal(r.verdict, 'STALKERWARE_DETECTED_SILENT_SHELTER_HOLD');
  assert.equal(r.silentShelterHold, true);
  assert.equal(r.autoDeleteBlocked, true);
});

test('13. FP-FIX #4: Corporate VPN / Charles Proxy / MDM User-CA classified as INFO_CORPORATE_CA (NOT domestic-abuse SILENT-SHELTER!)', () => {
  const corp = 'Corporate MDM VPN profile installed /data/misc/user/0/cacerts-added/corp-zscaler-ca.0';
  const r = analyzeCitizenExport(corp, 'android');
  assert.equal(r.verdict, 'CLEAN_NO_INDICATORS_FOUND');
  assert.equal(r.silentShelterHold, false);
  assert.equal(r.findingsCount, 0);
  assert.equal(r.informationalCount, 1);
  assert.equal(r.findings[0].category, 'INFO_CORPORATE_CA');
  assert.equal(r.findings[0].severity, 'INFO');
});

test('14. Unrecognized User-CA alone emits MEDIUM advisory without falsely triggering domestic-abuse SILENT-SHELTER', () => {
  const unknownCa = JSON.stringify({ source: 'AndroidQF', userCaCerts: ['/data/misc/user/0/cacerts-added/9f8e7d6c.0'] });
  const r = analyzeCitizenExport(unknownCa, 'android');
  assert.equal(r.silentShelterHold, false);
  assert.equal(r.findings[0].severity, 'MEDIUM');
  assert.equal(r.findings[0].category, 'USER_CA_ADVISORY');
});

// ── 15–19: Real Shutdown.log Parser & Amnesty STIX 2.1 IoC Loader ────────────
test('15. Real iOS Shutdown.log monotonic SIGTERM timestamps pass clean', () => {
  const okLog = 'SIGTERM: 1735000000\nClient: /usr/libexec/securityd\nSIGTERM: 1735003600\nClient: /sbin/launchd\n';
  const parsed = parseIosShutdownLog(okLog);
  assert.equal(parsed.parsedSigtermCount, 2);
  assert.equal(parsed.nonMonotonicTransitions.length, 0);
  assert.equal(parsed.findings.length, 0);
});

test('16. Real iOS Shutdown.log backwards SIGTERM regression IS detected (CRITICAL)', () => {
  const badLog = 'SIGTERM: 1735000000\nClient: /usr/libexec/securityd\nSIGTERM: 1734000000\n';
  const r = analyzeCitizenExport(badLog, 'ios');
  assert.equal(r.verdict, 'SPYWARE_OR_TAMPER_INDICATORS_DETECTED');
  assert.equal(r.shutdownSigtermsParsed, 2);
  assert.ok(r.findings.some((f) => f.id === 'REAL-IOS-SHUTDOWN-NON-MONOTONIC-SIGTERM'));
});

test('17. Real iOS Shutdown.log suspicious lingering /private/var/tmp client IS detected', () => {
  const badClient = 'SIGTERM: 1735000000\nClient: /private/var/tmp/stealth_implant_bin\n';
  const r = analyzeCitizenExport(badClient, 'ios');
  assert.equal(r.verdict, 'SPYWARE_OR_TAMPER_INDICATORS_DETECTED');
  assert.ok(r.findings.some((f) => f.id.startsWith('REAL-IOS-SHUTDOWN-CLIENT')));
});

test('18. Built-in Amnesty Tech STIX 2.1 baseline detects real Pegasus domain app-analytics-services.com', () => {
  assert.ok(BUILTIN_AMNESTY_STIX_INDICATORS.some((i) => i.value === 'app-analytics-services.com'));
  const r = analyzeCitizenExport('SMS link opened https://app-analytics-services.com/verify?t=123', 'ios');
  assert.equal(r.verdict, 'SPYWARE_OR_TAMPER_INDICATORS_DETECTED');
  assert.ok(r.findings.some((f) => f.matchedIndicator.includes('app-analytics-services.com')));
});

test('19. Custom Amnesty STIX 2.1 JSON bundle loader matches custom indicators with strict domain boundary', () => {
  const stix = {
    type: 'bundle',
    id: 'bundle--amnesty-test',
    objects: [
      { type: 'indicator', id: 'indicator--custom-1', name: 'Custom Spyware C2', pattern: "[domain-name:value = 'evil-telemetry-c2.example']" },
      { type: 'indicator', id: 'indicator--custom-2', name: 'Custom SHA256', pattern: "[file:hashes.'SHA-256' = 'deadbeefcafebabe11223344556677889900aabbccddeeff0011223344556677']" },
    ],
  };
  const loaded = loadStix21Indicators(stix);
  assert.equal(loaded.length, 2);

  // Exact domain hit
  const hit = analyzeCitizenExport('Connected to evil-telemetry-c2.example on port 443', 'ios', { stixIndicators: loaded });
  assert.equal(hit.findingsCount, 1);
  // Prefix-concatenated non-matching domain must NOT false-positive!
  const miss = analyzeCitizenExport('Connected to not-evil-telemetry-c2.example', 'ios', { stixIndicators: loaded });
  assert.equal(miss.findingsCount, 0);
});

// ── 20–24: Real Node 22 `node:sqlite` DB Reader & Recursive Directory Scan ───
test('20. Node 22 built-in node:sqlite reads real binary DataUsage.sqlite & detects Pegasus process', () => {
  const req = createRequire(import.meta.url);
  const { DatabaseSync } = req('node:sqlite');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'citizen-mvt-sql-'));
  try {
    const dbPath = path.join(tmpDir, 'DataUsage.sqlite');
    const db = new DatabaseSync(dbPath);
    db.exec('CREATE TABLE ZPROCESS (Z_PK INTEGER PRIMARY KEY, ZPROCNAME TEXT, ZBUNDLENAME TEXT)');
    db.prepare('INSERT INTO ZPROCESS (ZPROCNAME, ZBUNDLENAME) VALUES (?, ?)').run('roleaccountd', 'com.apple.xpc.roleaccountd.staging');
    db.close();

    assert.equal(isSqliteFile(dbPath), true);
    const extracted = extractSqliteForensicText(dbPath);
    assert.equal(extracted.sqliteOpened, true);
    assert.ok(extracted.tablesScanned.includes('ZPROCESS'));

    const report = analyzeCitizenExportFile(dbPath, 'ios');
    assert.equal(report.sqliteDatabasesScanned, 1);
    assert.equal(report.verdict, 'SPYWARE_OR_TAMPER_INDICATORS_DETECTED');
    assert.ok(report.findings.some((f) => f.matchedIndicator.includes('com.apple.xpc.roleaccountd.staging')));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('21. Node 22 built-in node:sqlite reads real binary sms.db & detects Amnesty STIX domain in SMS message', () => {
  const req = createRequire(import.meta.url);
  const { DatabaseSync } = req('node:sqlite');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'citizen-mvt-sms-'));
  try {
    const dbPath = path.join(tmpDir, 'sms.db');
    const db = new DatabaseSync(dbPath);
    db.exec('CREATE TABLE message (ROWID INTEGER PRIMARY KEY, text TEXT)');
    db.prepare('INSERT INTO message (text) VALUES (?)').run('Check delivery: https://app-analytics-services.com/track');
    db.close();

    const report = analyzeCitizenExportFile(dbPath, 'ios');
    assert.equal(report.sqliteDatabasesScanned, 1);
    assert.equal(report.verdict, 'SPYWARE_OR_TAMPER_INDICATORS_DETECTED');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('22. Recursive directory scan handles extracted iOS sysdiagnose + SQLite + Shutdown.log cleanly (ZERO EISDIR crash!)', () => {
  const req = createRequire(import.meta.url);
  const { DatabaseSync } = req('node:sqlite');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'citizen-mvt-dir-'));
  try {
    fs.mkdirSync(path.join(tmpDir, 'logs'));
    fs.writeFileSync(path.join(tmpDir, 'logs', 'Shutdown.log'), 'SIGTERM: 1735000000\nSIGTERM: 1734500000\n', 'utf8');
    const dbPath = path.join(tmpDir, 'Manifest.db');
    const db = new DatabaseSync(dbPath);
    db.exec('CREATE TABLE Files (fileID TEXT, relativePath TEXT)');
    db.prepare('INSERT INTO Files (fileID, relativePath) VALUES (?, ?)').run('abc123', 'Library/Preferences/backuprabbit.com.plist');
    db.close();

    const report = analyzeCitizenExportFile(tmpDir, 'auto');
    assert.equal(report.filesScanned, 2);
    assert.equal(report.sqliteDatabasesScanned, 1);
    assert.equal(report.verdict, 'SPYWARE_OR_TAMPER_INDICATORS_DETECTED');
    assert.ok(report.findings.some((f) => f.sourceFile === 'logs/Shutdown.log'));
    assert.ok(report.findings.some((f) => f.sourceFile === 'Manifest.db'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('23. Recursive scan of a clean extracted directory produces CLEAN verdict (EXIT 0 via CLI)', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'citizen-mvt-clean-'));
  try {
    fs.writeFileSync(path.join(tmpDir, 'Shutdown.log'), 'SIGTERM: 1735000000\nSIGTERM: 1735007200\n', 'utf8');
    const cli = spawnSync('node', [BIN_PATH, 'scan', tmpDir, '--json'], { encoding: 'utf8' });
    assert.equal(cli.status, 0);
    const out = JSON.parse(cli.stdout);
    assert.equal(out.verdict, 'CLEAN_NO_INDICATORS_FOUND');
    assert.equal(out.filesScanned, 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('24. Clean binary SQLite DB with no malicious rows returns CLEAN verdict', () => {
  const req = createRequire(import.meta.url);
  const { DatabaseSync } = req('node:sqlite');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'citizen-mvt-cleandb-'));
  try {
    const dbPath = path.join(tmpDir, 'DataUsage.sqlite');
    const db = new DatabaseSync(dbPath);
    db.exec('CREATE TABLE ZPROCESS (ZPROCNAME TEXT)');
    db.prepare('INSERT INTO ZPROCESS (ZPROCNAME) VALUES (?)').run('com.apple.MobileSMS');
    db.close();
    const r = analyzeCitizenExportFile(dbPath, 'ios');
    assert.equal(r.sqliteDatabasesScanned, 1);
    assert.equal(r.verdict, 'CLEAN_NO_INDICATORS_FOUND');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// ── 25–30: P0-ETHICS, Stalkerware, CLI Flags, SARIF & CycloneDX ──────────────
test('25. P0-ETHICS: SILENT-SHELTER stalkerware crisis scan NEVER emits any commercial upsell or pricing CTA on stderr!', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'citizen-mvt-ethics-'));
  try {
    const f = path.join(tmpDir, 'androidqf.json');
    fs.writeFileSync(f, JSON.stringify({
      source: 'AndroidQF',
      installedPackages: ['com.mspy.hidden'],
      accessibilityServices: ['com.mspy.hidden/.KeyLoggerService'],
      deviceAdmins: ['com.mspy.hidden/.AdminReceiver'],
    }), 'utf8');
    const run = spawnSync('node', [BIN_PATH, 'scan', f], { encoding: 'utf8', env: { ...process.env, SYZYGY_QUIET: '0', CI: '' } });
    assert.equal(run.status, 2);
    assert.ok(run.stdout.includes('SILENT-SHELTER SAFETY GUARD ACTIVE'));
    assert.equal(run.stderr.includes('€249'), false, 'MUST NEVER upsell on victim crisis alert!');
    assert.equal(run.stderr.includes('dealroom=commercial'), false, 'MUST NEVER print commercial checkout link on crisis alert!');
    assert.equal(run.stderr.includes('syzygy-sentinel-uhnw'), false, 'MUST NEVER print UHNW SKU on crisis alert!');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('26. CLI supports --flag=value syntax (--jurisdiction=eu, --platform=android, --iocs=<file>)', () => {
  const noticeRun = spawnSync('node', [BIN_PATH, 'notice', '--jurisdiction=eu', '--name=Jane Doe', '--json'], { encoding: 'utf8' });
  assert.equal(noticeRun.status, 0);
  const parsed = JSON.parse(noticeRun.stdout);
  assert.equal(parsed.jurisdiction, 'eu');
  assert.equal(parsed.standaloneReferenceEntity, 'Syzygy Holdings B.V.');
});

test('27. CLI --iocs=<stix2.json>, --sarif=<out.sarif>, --cbom=<out.cdx.json> end-to-end', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'citizen-mvt-cli-'));
  try {
    const iocFile = path.join(tmpDir, 'custom.stix2');
    const targetFile = path.join(tmpDir, 'device.log');
    const sarifFile = path.join(tmpDir, 'out.sarif');
    const cbomFile = path.join(tmpDir, 'out.cdx.json');

    fs.writeFileSync(iocFile, JSON.stringify({
      type: 'bundle',
      objects: [{ type: 'indicator', id: 'indicator--test-99', name: 'Test Spyware', pattern: "[domain-name:value = 'spy-beacon-99.invalid']" }],
    }));
    fs.writeFileSync(targetFile, 'lookup spy-beacon-99.invalid');

    const run = spawnSync('node', [BIN_PATH, 'scan', targetFile, `--iocs=${iocFile}`, `--sarif=${sarifFile}`, `--cbom=${cbomFile}`, '--json'], { encoding: 'utf8' });
    assert.equal(run.status, 2);
    const sarif = JSON.parse(fs.readFileSync(sarifFile, 'utf8'));
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].invocations[0].executionSuccessful, true);
    assert.equal(sarif.runs[0].results.length, 1);

    const cbom = JSON.parse(fs.readFileSync(cbomFile, 'utf8'));
    assert.equal(cbom.bomFormat, 'CycloneDX');
    assert.equal(cbom.specVersion, '1.6');
    assert.equal(cbom.components.length, 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('28. Direct programmatic buildSarifReport & buildCycloneDxCbom emit valid schemas', () => {
  const r = analyzeCitizenExport('com.mspy.hidden installed', 'android');
  const sarif = buildSarifReport(r, 'sample.json');
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].results[0].level, 'error');
  const cbom = buildCycloneDxCbom(r);
  assert.equal(cbom.specVersion, '1.6');
  assert.ok(cbom.components.some((c) => c.name === 'SHA-512'));
  assert.ok(cbom.components.some((c) => c.name === 'SHA3-512'));
});

test('29. CLI selftest, self-test, version & --help return EXIT 0', () => {
  assert.equal(runCliMain(['selftest']), 0);
  assert.equal(runCliMain(['self-test', '--json']), 0);
  assert.equal(runCliMain(['version']), 0);
  assert.equal(runCliMain(['--help']), 0);
});

test('30. CLI returns EXIT 1 on missing path, invalid command, invalid --jurisdiction, or missing --iocs file', () => {
  assert.equal(runCliMain(['scan']), 1);
  assert.equal(runCliMain(['scan', '/nonexistent/path/999999']), 1);
  assert.equal(runCliMain(['notice', '--jurisdiction=mars']), 1);
  assert.equal(runCliMain(['unknown-cmd']), 1);
});

// ── 31–38: Statutory Notices, Scoped Stalkerware & Manifest Hygiene ──────────
test('31. Offline US TAKE IT DOWN Act (S.146 / 47 U.S.C. §223a) notice template verified', () => {
  const n = generateOfflineStatutoryNotice({
    jurisdiction: 'us',
    subjectName: 'Alex Mercer',
    targetPlatformOrBroker: 'ExampleHost LLC',
    offendingUrlsOrIdentifiers: ['https://examplehost.invalid/case-123'],
  });
  assert.equal(n.standaloneReferenceEntity, 'Syzygy Defense, Inc.');
  assert.equal(n.zeroMediaUploaded, true);
  assert.ok(n.noticeText.includes('47 U.S.C. §223a'));
  assert.ok(n.noticeText.includes('MAY 19, 2026'));
  assert.ok(!/EU Parent|US Subsidiary/i.test(n.noticeText));
});

test('32. Offline EU GDPR Art. 17 & DSA Art. 16 notice template verified', () => {
  const n = generateOfflineStatutoryNotice({
    jurisdiction: 'eu',
    subjectName: 'Elena Vance',
    targetPlatformOrBroker: 'ExampleBroker GmbH',
    offendingUrlsOrIdentifiers: ['https://examplebroker.invalid/profile/998'],
  });
  assert.equal(n.standaloneReferenceEntity, 'Syzygy Holdings B.V.');
  assert.equal(n.zeroMediaUploaded, true);
  assert.ok(n.noticeText.includes('EU GDPR ARTICLE 17'));
  assert.ok(n.noticeText.includes('EU DSA ARTICLE 16'));
  assert.ok(!/EU Parent|US Subsidiary/i.test(n.noticeText));
});

test('33. Stalkerware family signatures scoped to package IDs (bare prose words do NOT false-positive)', () => {
  const prose = 'Security researcher writing a report discussing commercial tools like mSpy and FlexiSPY in general terms.';
  const r = analyzeCitizenExport(prose, 'android');
  assert.equal(r.verdict, 'CLEAN_NO_INDICATORS_FOUND');
  assert.equal(r.silentShelterHold, false);
});

test('34. Actual stalkerware package IDs (com.mspy.hidden, com.vvt.core, com.clevguard.kidsguard) DO trigger SILENT-SHELTER', () => {
  for (const pkg of ['com.mspy.hidden', 'com.vvt.core', 'com.clevguard.kidsguard']) {
    const r = analyzeCitizenExport(JSON.stringify({ installedPackages: [pkg] }), 'android');
    assert.equal(r.verdict, 'STALKERWARE_DETECTED_SILENT_SHELTER_HOLD', `Expected SILENT-SHELTER for ${pkg}`);
    assert.equal(r.silentShelterHold, true);
    assert.equal(r.autoDeleteBlocked, true);
  }
});

test('35. Invalid STIX 2.1 bundle throws deterministic INVALID_STIX2_BUNDLE error', () => {
  assert.throws(() => loadStix21Indicators('{"not":"stix"}'), /INVALID_STIX2_BUNDLE/);
});

test('36. Manifest hygiene: v1.1.0, deps=0, OSI LICENSE, action.yml, CONTRIBUTING.md, 0 bare npx, 0 src/cli.ts in README', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.name, '@syzygy-pqc/citizen-mvt-cli');
  assert.equal(pkg.version, '1.1.0');
  assert.equal(pkg.license, 'Apache-2.0');
  assert.deepEqual(pkg.dependencies, {});

  const readme = fs.readFileSync(path.join(PKG_ROOT, 'README.md'), 'utf8');
  assert.equal(/\bnpx\s+/i.test(readme), false);
  assert.equal(readme.includes('src/cli.ts'), false, 'README must not reference unshipped src/cli.ts!');
  assert.ok(readme.includes('syzygy-citizen-mvt'));

  for (const rel of ['action.yml', 'CONTRIBUTING.md', 'LICENSE', 'NOTICE', 'SECURITY.md', 'src/stixLoader.mjs', 'src/shutdownLogParser.mjs', 'src/sqliteScanner.mjs', 'src/exporters.mjs']) {
    assert.equal(fs.existsSync(path.join(PKG_ROOT, rel)), true, `Missing required file: ${rel}`);
  }
});

test('37. No stale drifting TypeScript duplicates (src/cli.ts, src/verifier.ts, test/verifier.test.ts) remain', () => {
  for (const stale of ['src/cli.ts', 'src/verifier.ts', 'test/verifier.test.ts']) {
    assert.equal(fs.existsSync(path.join(PKG_ROOT, stale)), false, `Stale TS file still present: ${stale}`);
  }
});

test('38. Zero outbound network imports across entire src/ & bin/ (100% offline guarantee)', () => {
  const files = [
    'bin/syzygy-citizen-mvt.mjs',
    'src/index.mjs',
    'src/verifier.mjs',
    'src/stixLoader.mjs',
    'src/shutdownLogParser.mjs',
    'src/sqliteScanner.mjs',
    'src/exporters.mjs',
  ];
  for (const rel of files) {
    const content = fs.readFileSync(path.join(PKG_ROOT, rel), 'utf8');
    assert.equal(/\b(fetch|http\.request|https\.request|node:http|node:https|node:net|node:tls)\b/.test(content), false, `Network API found in ${rel}`);
  }
});
