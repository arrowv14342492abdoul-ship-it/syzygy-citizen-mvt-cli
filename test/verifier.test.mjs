/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Node 22 native test suite (`node:test`) for `@syzygy-pqc/citizen-mvt-cli@1.0.0`.
 * Zero external runtime dependencies.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  ANDROID_STALKERWARE_SIGNATURES,
  analyzeCitizenExport,
  analyzeCitizenExportFile,
  generateOfflineStatutoryNotice,
} from '../src/verifier.mjs';
import { main as runCliMain } from '../bin/syzygy-citizen-mvt.mjs';

test('1. Catalogs >= 33 Android stalkerware families', () => {
  assert.ok(ANDROID_STALKERWARE_SIGNATURES.length >= 33);
});

test('2. Clean iOS 26 sysdiagnose produces CLEAN verdict with 1024-bit dual-hash', () => {
  const cleanIosText = [
    '[2026-12-21 00:10:00 UTC] SIGTERM barrier: 0 lingering unindexed clients',
    'pid 1 -> /sbin/launchd [SIGNED_APPLE_PLATFORM_BINARY]',
    'pid 68 -> /usr/libexec/securityd [SEP_KEYBAG_SEALED]',
    'SPTM / A19 MIE: 0 tag faults',
  ].join('\n');
  const cleanReport = analyzeCitizenExport(cleanIosText, 'ios');
  assert.equal(cleanReport.offlineZeroTelemetryVerified, true);
  assert.equal(cleanReport.verdict, 'CLEAN_NO_INDICATORS_FOUND');
  assert.equal(cleanReport.riskScore, 0);
  assert.equal(cleanReport.findingsCount, 0);
  assert.equal(cleanReport.silentShelterHold, false);
  assert.equal(cleanReport.autoDeleteBlocked, false);
  assert.equal(cleanReport.evidenceDualDigest.sha512Hex.length, 128);
  assert.equal(cleanReport.evidenceDualDigest.sha3_512Hex.length, 128);
  assert.equal(cleanReport.evidenceDualDigest.combinedHex.length, 256);
});

test('3. Detects Paragon Graphite / BIGPRETZEL & CVE-2025-55177 WhatsApp zero-click', () => {
  const graphiteReport = analyzeCitizenExport(
    'WhatsApp sync anomaly CVE-2025-55177 + Paragon Graphite BIGPRETZEL PDF crash + CVE-2025-43300',
    'ios',
  );
  assert.equal(graphiteReport.verdict, 'SPYWARE_OR_TAMPER_INDICATORS_DETECTED');
  assert.ok(graphiteReport.findings.some((f) => f.threatFamily.includes('Paragon Graphite')));
  assert.ok(graphiteReport.findings.some((f) => f.cves.includes('CVE-2025-55177')));
});

test('4. Detects DarkSword Data-Only, Coruna & iOS 26 Shutdown.log Overwrite gap', () => {
  const darkswordJson = {
    os: 'ios26',
    osAnalyticsBootCount: 14,
    shutdownLogBootCount: 9,
    notes: 'DarkSword CVE-2025-31200 DATA_ONLY_SANDBOX_MUTATION + Coruna beacon',
  };
  const darkswordReport = analyzeCitizenExport(darkswordJson, 'ios');
  assert.equal(darkswordReport.verdict, 'SPYWARE_OR_TAMPER_INDICATORS_DETECTED');
  assert.ok(darkswordReport.findings.some((f) => f.threatFamily.includes('DarkSword')));
  assert.ok(darkswordReport.findings.some((f) => f.threatFamily.includes('Coruna')));
  assert.ok(darkswordReport.findings.some((f) => f.threatFamily.includes('Shutdown.log Overwrite')));
});

test('5. Android stalkerware enforces SILENT-SHELTER hold + autoDeleteBlocked === true', () => {
  const androidStalkerwareExport = {
    source: 'AndroidQF',
    installedPackages: ['com.mspy.hidden', 'com.android.settings'],
    accessibilityServices: ['com.mspy.hidden/.KeystrokeAccessibilityService'],
    deviceAdmins: ['com.mspy.hidden/.StealthAdminReceiver'],
    hiddenLauncherApps: ['com.mspy.hidden'],
    userCaCerts: ['/data/misc/user/0/cacerts-added/4f92ab11.0'],
  };
  const stalkerReport = analyzeCitizenExport(androidStalkerwareExport, 'android');
  assert.equal(stalkerReport.detectedPlatform, 'android');
  assert.equal(stalkerReport.verdict, 'STALKERWARE_DETECTED_SILENT_SHELTER_HOLD');
  assert.equal(stalkerReport.stalkerwareDetected, true);
  assert.equal(stalkerReport.silentShelterHold, true);
  assert.equal(stalkerReport.autoDeleteBlocked, true);
  assert.ok(stalkerReport.safetyBanner && stalkerReport.safetyBanner.includes('DO NOT AUTO-DELETE STALKERWARE'));
  assert.ok(stalkerReport.findings.length >= 3);
});

test('6. Detects Android NoviSpy & Cellebrite UFED extraction trace', () => {
  const novispyReport = analyzeCitizenExport(
    'dumpsys package: com.android.system.update.bridge (NoviSpy) | CELLEBRITE_UFED USB trace',
    'android',
  );
  assert.equal(novispyReport.verdict, 'SPYWARE_OR_TAMPER_INDICATORS_DETECTED');
  assert.ok(novispyReport.findings.some((f) => f.threatFamily.includes('NoviSpy')));
});

test('7. Local file scan & CLI selftest / self-test pass', () => {
  const tmpFile = path.join(os.tmpdir(), `citizen-mvt-test-${Date.now()}.json`);
  try {
    fs.writeFileSync(
      tmpFile,
      JSON.stringify({ source: 'AndroidQF', installedPackages: ['com.mspy.hidden'] }, null, 2),
      'utf8',
    );
    const fileReport = analyzeCitizenExportFile(tmpFile, 'auto');
    assert.equal(fileReport.silentShelterHold, true);
    assert.equal(fileReport.autoDeleteBlocked, true);
    assert.equal(runCliMain(['selftest']), 0);
    assert.equal(runCliMain(['self-test']), 0);
  } finally {
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
  }
});

test('8. Offline US TAKE IT DOWN Act (S.146) & EU GDPR Art. 17 / DSA Art. 16 notice templates', () => {
  const usNotice = generateOfflineStatutoryNotice({
    jurisdiction: 'us',
    subjectName: 'Alex Mercer',
    targetPlatformOrBroker: 'ExampleHost LLC',
    offendingUrlsOrIdentifiers: ['https://examplehost.invalid/case-123'],
  });
  assert.equal(usNotice.standaloneReferenceEntity, 'Syzygy Defense, Inc.');
  assert.equal(usNotice.zeroMediaUploaded, true);
  assert.ok(usNotice.noticeText.includes('US TAKE IT DOWN ACT (S.146'));
  assert.ok(usNotice.noticeText.includes('MAY 19, 2026'));

  const euNotice = generateOfflineStatutoryNotice({
    jurisdiction: 'eu',
    subjectName: 'Elena Vance',
    targetPlatformOrBroker: 'ExampleBroker GmbH',
    offendingUrlsOrIdentifiers: ['https://examplebroker.invalid/profile/998'],
  });
  assert.equal(euNotice.standaloneReferenceEntity, 'Syzygy Holdings B.V.');
  assert.equal(euNotice.zeroMediaUploaded, true);
  assert.ok(euNotice.noticeText.includes('EU GDPR ARTICLE 17'));
  assert.ok(euNotice.noticeText.includes('EU DSA ARTICLE 16'));
});
