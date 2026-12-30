/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Automated Verification Suite for `@syzygy-pqc/citizen-mvt-cli`
 * Run via: `yarn tsx packages/syzygy-citizen-mvt-cli/test/verifier.test.ts`
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  ANDROID_STALKERWARE_SIGNATURES,
  analyzeCitizenExport,
  analyzeCitizenExportFile,
  generateOfflineStatutoryNotice,
} from '../src/verifier.ts';
import { main as runCliMain } from '../src/cli.ts';

function runTests(): void {
  // 1. Verify >= 33+ Android stalkerware families cataloged
  assert.ok(
    ANDROID_STALKERWARE_SIGNATURES.length >= 33,
    `Expected >= 33 Android stalkerware families, got ${ANDROID_STALKERWARE_SIGNATURES.length}`,
  );
  console.log(`[PASS] 1. Cataloged ${ANDROID_STALKERWARE_SIGNATURES.length} (>=33+) Android stalkerware families`);

  // 2. Clean iOS 26 sysdiagnose produces CLEAN verdict with zero alerts & deterministic dual-hash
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
  console.log('[PASS] 2. Clean iOS 26 sysdiagnose -> CLEAN_NO_INDICATORS_FOUND + 1024-bit Dual-Hash');

  // 3. 2025-2026 Paragon Graphite / BIGPRETZEL + CVE-2025-55177 WhatsApp zero-click
  const graphiteReport = analyzeCitizenExport(
    'WhatsApp sync anomaly CVE-2025-55177 + Paragon Graphite BIGPRETZEL PDF crash + CVE-2025-43300',
    'ios',
  );
  assert.equal(graphiteReport.verdict, 'SPYWARE_OR_TAMPER_INDICATORS_DETECTED');
  assert.ok(graphiteReport.findings.some((f) => f.threatFamily.includes('Paragon Graphite')));
  assert.ok(graphiteReport.findings.some((f) => f.cves.includes('CVE-2025-55177')));
  console.log('[PASS] 3. Detected Paragon Graphite / BIGPRETZEL & CVE-2025-55177 WhatsApp zero-click');

  // 4. DarkSword iOS 26 Data-Only Chain + Coruna + iOS 26 Shutdown.log Overwrite (structured boot gap)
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
  console.log('[PASS] 4. Detected DarkSword Data-Only, Coruna & iOS 26 Shutdown.log Overwrite gap');

  // 5. Android Stalkerware (AndroidQF JSON: mSpy + Accessibility + DeviceAdmin + User-CA MITM)
  // MUST enforce SILENT-SHELTER hold + autoDeleteBlocked === true + safetyBanner!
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
  assert.equal(stalkerReport.silentShelterHold, true, 'SILENT-SHELTER hold MUST engage on stalkerware');
  assert.equal(stalkerReport.autoDeleteBlocked, true, 'autoDeleteBlocked MUST be true on stalkerware');
  assert.ok(stalkerReport.safetyBanner && stalkerReport.safetyBanner.includes('DO NOT AUTO-DELETE STALKERWARE'));
  assert.ok(stalkerReport.findings.length >= 3);
  console.log('[PASS] 5. Android Stalkerware detected & MANDATORY SILENT-SHELTER no-auto-delete guard verified');

  // 6. Android NoviSpy physical extraction trace
  const novispyReport = analyzeCitizenExport(
    'dumpsys package: com.android.system.update.bridge (NoviSpy) | CELLEBRITE_UFED USB trace',
    'android',
  );
  assert.equal(novispyReport.verdict, 'SPYWARE_OR_TAMPER_INDICATORS_DETECTED');
  assert.ok(novispyReport.findings.some((f) => f.threatFamily.includes('NoviSpy')));
  console.log('[PASS] 6. Detected Android NoviSpy & Cellebrite UFED extraction trace');

  // 7. File-based scan + CLI `scan` and `self-test` execution
  const tmpFile = path.join(os.tmpdir(), `citizen-mvt-test-${Date.now()}.json`);
  try {
    fs.writeFileSync(tmpFile, JSON.stringify(androidStalkerwareExport, null, 2), 'utf8');
    const fileReport = analyzeCitizenExportFile(tmpFile, 'auto');
    assert.equal(fileReport.silentShelterHold, true);
    assert.equal(fileReport.autoDeleteBlocked, true);
    assert.equal(runCliMain(['self-test']), 0);
  } finally {
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
  }
  console.log('[PASS] 7. Local file scan & CLI self-test verified');

  // 8. Offline US TAKE IT DOWN Act (S.146 live May 19, 2026) & EU GDPR Art. 17 / DSA Art. 16 notice templates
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
  assert.ok(usNotice.noticeText.includes('48 HOURS'));
  assert.ok(!/EU Parent|US Subsidiary/i.test(usNotice.noticeText));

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
  assert.ok(!/EU Parent|US Subsidiary/i.test(euNotice.noticeText));
  console.log('[PASS] 8. Offline US TAKE IT DOWN Act (S.146 live May 19, 2026) & EU GDPR Art. 17 / DSA Art. 16 notice templates verified');

  console.log('\n=== ALL 8/8 @syzygy-pqc/citizen-mvt-cli OFFLINE VERIFICATION TESTS PASSED ===');
}

runTests();
