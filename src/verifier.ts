/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/citizen-mvt-cli — Core 100% Offline Zero-Telemetry Verifier Engine
 *
 * Strictly uses Node.js built-in modules (`node:crypto`, `node:fs`) — ZERO network calls,
 * ZERO telemetry, ZERO cloud uploads.
 *
 * Standalone Legal Entities (Reference Routing for Statutory Templates):
 *   - Standalone EU Entity: Syzygy Holdings B.V. (Netherlands · EU GDPR Art. 17 / DSA Art. 16)
 *   - Standalone US Entity: Syzygy Defense, Inc. (United States · US TAKE IT DOWN Act S.146 Live May 19, 2026)
 */

import crypto from 'node:crypto';
import fs from 'node:fs';

export type CitizenPlatformHint = 'auto' | 'ios' | 'android';

export interface CitizenForensicFinding {
  readonly id: string;
  readonly platform: 'ios' | 'android' | 'dual-os';
  readonly category: 'MERCENARY_SPYWARE' | 'ANTI_FORENSIC' | 'STALKERWARE' | 'PHYSICAL_EXTRACTION';
  readonly severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  readonly threatFamily: string;
  readonly cves: readonly string[];
  readonly matchedIndicator: string;
  readonly explanation: string;
  readonly requiresSilentShelter: boolean;
}

export interface CitizenVerificationReport {
  readonly schema: 'SYZYGY-CITIZEN-MVT-CLI-V1';
  readonly offlineZeroTelemetryVerified: true;
  readonly analyzedAtIso: string;
  readonly detectedPlatform: 'ios' | 'android' | 'mixed';
  readonly inputBytes: number;
  readonly evidenceDualDigest: {
    readonly algorithm: 'SHA-512||SHA3-512';
    readonly sha512Hex: string;
    readonly sha3_512Hex: string;
    readonly combinedHex: string;
  };
  readonly verdict:
    | 'CLEAN_NO_INDICATORS_FOUND'
    | 'STALKERWARE_DETECTED_SILENT_SHELTER_HOLD'
    | 'SPYWARE_OR_TAMPER_INDICATORS_DETECTED';
  readonly riskScore: number;
  readonly findingsCount: number;
  readonly findings: readonly CitizenForensicFinding[];
  readonly stalkerwareDetected: boolean;
  readonly silentShelterHold: boolean;
  readonly autoDeleteBlocked: boolean;
  readonly safetyBanner: string | null;
  readonly helplines: ReadonlyArray<{ region: string; contact: string }>;
  readonly recommendedNextSteps: readonly string[];
}

export interface AndroidStalkerwareFamilySignature {
  readonly family: string;
  readonly pattern: RegExp;
}

/**
 * 36 verified commercial Android stalkerware families (33+ coverage).
 */
export const ANDROID_STALKERWARE_SIGNATURES: readonly AndroidStalkerwareFamilySignature[] = [
  { family: 'mSpy', pattern: /\b(mspy|com\.mspy\.|org\.mspy\.|update\.service\.mspy)\b/i },
  { family: 'FlexiSPY', pattern: /\b(flexispy|com\.vvt\.|com\.android\.system\.flexi)\b/i },
  { family: 'Cocospy', pattern: /\b(cocospy|com\.cocospy\.)\b/i },
  { family: 'Spyic', pattern: /\b(spyic|com\.spyic\.)\b/i },
  { family: 'Hoverwatch', pattern: /\b(hoverwatch|com\.refog\.|com\.hoverwatch\.)\b/i },
  { family: 'Cerberus (Abused)', pattern: /\b(com\.lsdroid\.cerberus|cerberus\.hidden)\b/i },
  { family: 'Reptilicus', pattern: /\b(reptilicus|com\.reptilicus\.)\b/i },
  { family: 'LetMeSpy', pattern: /\b(letmespy|com\.letmespy\.)\b/i },
  { family: 'KidGuard', pattern: /\b(kidguard|com\.kidguard\.)\b/i },
  { family: 'uMobix', pattern: /\b(umobix|com\.umobix\.)\b/i },
  { family: 'Eyezy', pattern: /\b(eyezy|com\.eyezy\.)\b/i },
  { family: 'SpyBubble Pro', pattern: /\b(spybubble|com\.spybubble\.)\b/i },
  { family: 'XNSPY', pattern: /\b(xnspy|com\.xnspy\.)\b/i },
  { family: 'TheTruthSpy', pattern: /\b(thetruthspy|com\.thetruthspy\.)\b/i },
  { family: 'Spyier', pattern: /\b(spyier|com\.spyier\.)\b/i },
  { family: 'Minispy', pattern: /\b(minispy|com\.minispy\.)\b/i },
  { family: 'Neatspy', pattern: /\b(neatspy|com\.neatspy\.)\b/i },
  { family: 'Spyzie', pattern: /\b(spyzie|com\.spyzie\.)\b/i },
  { family: 'TrackMyPhone', pattern: /\b(trackmyphone|com\.trackmyphone\.)\b/i },
  { family: 'iKeyMonitor', pattern: /\b(ikeymonitor|com\.awosoft\.ikeymonitor)\b/i },
  { family: 'MobileTrackerFree', pattern: /\b(mobiletrackerfree|com\.mobiletrackerfree\.)\b/i },
  { family: 'ClevGuard KidsGuard Pro', pattern: /\b(kidsguard|com\.clevguard\.)\b/i },
  { family: 'SpyHuman', pattern: /\b(spyhuman|com\.spyhuman\.)\b/i },
  { family: 'Copy9', pattern: /\b(copy9|com\.copy9\.)\b/i },
  { family: 'GuestSpy', pattern: /\b(guestspy|com\.guestspy\.)\b/i },
  { family: 'Highster Mobile', pattern: /\b(highster|com\.highstermobile\.)\b/i },
  { family: 'PhoneSpector', pattern: /\b(phonespector|com\.phonespector\.)\b/i },
  { family: 'Auto Forward', pattern: /\b(autoforward|com\.autoforward\.)\b/i },
  { family: 'OneMonitar', pattern: /\b(onemonitar|com\.onemonitar\.)\b/i },
  { family: 'TiSPY', pattern: /\b(tispy|com\.tispy\.)\b/i },
  { family: 'Snoopza', pattern: /\b(snoopza|com\.snoopza\.)\b/i },
  { family: 'ShadowSpy / Chamar', pattern: /\b(shadowspy|chamar\.spy)\b/i },
  { family: 'CatWatchful', pattern: /\b(catwatchful|com\.catwatchful\.)\b/i },
  { family: 'Spylix', pattern: /\b(spylix|com\.spylix\.)\b/i },
  { family: 'Phonsee', pattern: /\b(phonsee|com\.phonsee\.)\b/i },
  { family: 'Haqerra', pattern: /\b(haqerra|com\.haqerra\.)\b/i },
] as const;

export const SILENT_SHELTER_HELPLINES: ReadonlyArray<{ region: string; contact: string }> = [
  { region: 'European Union (Pan-EU Helpline)', contact: '116 016 (24/7 Confidential)' },
  { region: 'Netherlands (Veilig Thuis)', contact: '0800-2000 (24/7 Free & Anonymous)' },
  { region: 'United States (NDVH)', contact: '1-800-799-7233 (SAFE) / Text START to 88788' },
  { region: 'United Kingdom (Domestic Abuse Helpline)', contact: '0808 2000 247 (24/7 Free)' },
  { region: 'Coalition Against Stalkerware', contact: 'https://stopstalkerware.org' },
];

export const SILENT_SHELTER_BANNER = [
  '================================================================================',
  '  [SILENT-SHELTER SAFETY GUARD ACTIVE — DO NOT AUTO-DELETE STALKERWARE!]',
  '================================================================================',
  '  Stalkerware or covert partner-monitoring heuristics were detected on this',
  '  export. Immediately uninstalling or disabling the app can send a live alert',
  '  to an abusive perpetrator and escalate physical danger.',
  '',
  '  1. AUTO-DELETE IS HARD-BLOCKED BY DESIGN (autoDeleteBlocked = true).',
  '  2. Use a separate SAFE device to contact a domestic-violence advocate.',
  '  3. Preserve this JSON export + its SHA-512||SHA3-512 hash for FRE 902(14) /',
  '     EU eIDAS 2.0 legal documentation BEFORE modifying the suspect phone.',
  '  4. Confidential 24/7 Helplines: EU 116 016 | NL 0800-2000 | US 1-800-799-7233',
  '================================================================================',
].join('\n');

interface DetectionRule {
  readonly id: string;
  readonly platform: 'ios' | 'android' | 'dual-os';
  readonly category: CitizenForensicFinding['category'];
  readonly severity: CitizenForensicFinding['severity'];
  readonly threatFamily: string;
  readonly cves: readonly string[];
  readonly pattern: RegExp;
  readonly explanation: string;
  readonly requiresSilentShelter: boolean;
}

const CORE_DETECTION_RULES: readonly DetectionRule[] = [
  {
    id: 'RULE-2026-PARAGON-GRAPHITE',
    platform: 'dual-os',
    category: 'MERCENARY_SPYWARE',
    severity: 'CRITICAL',
    threatFamily: 'Paragon Graphite / BIGPRETZEL',
    cves: ['CVE-2025-43200', 'CVE-2025-55177'],
    pattern: /BIGPRETZEL|Paragon\s*Graphite|CVE-2025-43200|graphite[_-]?implant/i,
    explanation:
      'Matches 2025–2026 Paragon Graphite / BIGPRETZEL zero-click PDF / iCloud-link spyware indicator.',
    requiresSilentShelter: false,
  },
  {
    id: 'RULE-2026-WHATSAPP-55177',
    platform: 'dual-os',
    category: 'MERCENARY_SPYWARE',
    severity: 'CRITICAL',
    threatFamily: 'CVE-2025-55177 WhatsApp Zero-Click Chain',
    cves: ['CVE-2025-55177', 'CVE-2025-43300'],
    pattern: /CVE-2025-55177|CVE-2025-43300|whatsapp[_ -]?linked[_ -]?device[_ -]?sync[_ -]?bypass/i,
    explanation:
      'Matches CVE-2025-55177 WhatsApp linked-device sync authorization bypass chained with OS ImageIO CVE-2025-43300.',
    requiresSilentShelter: false,
  },
  {
    id: 'RULE-2026-DARKSWORD-DATAONLY',
    platform: 'ios',
    category: 'MERCENARY_SPYWARE',
    severity: 'CRITICAL',
    threatFamily: 'DarkSword iOS 18/26 Data-Only Chain',
    cves: ['CVE-2025-31200', 'CVE-2025-31201'],
    pattern: /DarkSword|CVE-2025-31200|CVE-2025-31201|DATA_ONLY_SANDBOX_MUTATION|A19_MIE_GRANULE_PROBE/i,
    explanation:
      'Matches DarkSword iOS 18/26 pure data-only kernel/credential mutation or A19 MIE tag-granule probe.',
    requiresSilentShelter: false,
  },
  {
    id: 'RULE-2026-CORUNA',
    platform: 'dual-os',
    category: 'MERCENARY_SPYWARE',
    severity: 'CRITICAL',
    threatFamily: 'Coruna Cross-OS Espionage Implant',
    cves: ['CORUNA-MODULAR-2026'],
    pattern: /\bCoruna\b|CORUNA_IMPLANT|coruna\.beacon/i,
    explanation:
      'Matches 2025–2026 Coruna modular cross-OS encrypted-messenger harvesting indicator.',
    requiresSilentShelter: false,
  },
  {
    id: 'RULE-2026-IOS26-SHUTDOWN-OVERWRITE',
    platform: 'ios',
    category: 'ANTI_FORENSIC',
    severity: 'CRITICAL',
    threatFamily: 'iOS 26 Shutdown.log Overwrite / Truncation',
    cves: ['IOS26-SHUTDOWNLOG-ROTATION-GAP'],
    pattern: /SHUTDOWN_LOG_OVERWRITE|BOOT_EPOCH_TRUNCATION|RING_GAP_DETECTED|shutdown\.log.*truncated/i,
    explanation:
      'Detected anti-forensic iOS 26 Shutdown.log overwrite or non-monotonic reboot-epoch gap.',
    requiresSilentShelter: false,
  },
  {
    id: 'RULE-NSO-PEGASUS',
    platform: 'ios',
    category: 'MERCENARY_SPYWARE',
    severity: 'CRITICAL',
    threatFamily: 'NSO Pegasus',
    cves: ['CVE-2021-30860', 'CVE-2023-41064', 'CVE-2023-41061'],
    pattern: /com\.apple\.xpc\.roleaccountd\.staging|\/exec\/bh\b|FORCEDENTRY|BLASTPASS|cloud-metrics-push-cdn\.net/i,
    explanation:
      'Matches NSO Pegasus staging directory, orphaned `bh` process, FORCEDENTRY/BLASTPASS, or known Amnesty STIX 2.1 C2 domain.',
    requiresSilentShelter: false,
  },
  {
    id: 'RULE-OPERATION-TRIANGULATION',
    platform: 'ios',
    category: 'MERCENARY_SPYWARE',
    severity: 'CRITICAL',
    threatFamily: 'Operation Triangulation',
    cves: ['CVE-2023-41990', 'CVE-2023-32434', 'CVE-2023-38606'],
    pattern: /BackupAgent|adjust_truetype_table|backuprabbit\.com|ans74120\.com/i,
    explanation:
      'Matches Operation Triangulation deprecated BackupAgent execution, FontParser opcode, or C2 domain.',
    requiresSilentShelter: false,
  },
  {
    id: 'RULE-INTELLEXA-PREDATOR',
    platform: 'dual-os',
    category: 'MERCENARY_SPYWARE',
    severity: 'CRITICAL',
    threatFamily: 'Intellexa Predator',
    cves: ['CVE-2023-41991', 'CVE-2023-41992', 'CVE-2023-41993'],
    pattern: /\/private\/var\/tmp\/Helper|news-verify-portal\.org|EXC_ARM_MTE_TAG_FAULT/i,
    explanation:
      'Matches Intellexa Predator stage-2 daemon, redirect C2 domain, or synchronous ARMv9 MTE tag fault.',
    requiresSilentShelter: false,
  },
  {
    id: 'RULE-ANDROID-NOVISPY',
    platform: 'android',
    category: 'PHYSICAL_EXTRACTION',
    severity: 'CRITICAL',
    threatFamily: 'NoviSpy Android (Physical Cellebrite-Assisted Implant)',
    cves: ['NOVISPY-USB-UNLOCK-2025'],
    pattern: /NoviSpy|com\.android\.system\.update\.bridge|CELLEBRITE_UFED|GRAYKEY_PAIR_RECORD/i,
    explanation:
      'Matches NoviSpy Android post-unlock sideloaded spyware or physical Cellebrite/GrayKey extraction trace.',
    requiresSilentShelter: false,
  },
  {
    id: 'RULE-ANDROID-USER-CA-MITM',
    platform: 'android',
    category: 'STALKERWARE',
    severity: 'HIGH',
    threatFamily: 'Android Rogue User-CA TLS Interception Certificate',
    cves: ['STALKERWARE-USER-CA-MITM'],
    pattern: /\/data\/misc\/user\/\d+\/cacerts-added\/|USER_CA_MITM_INSTALLED|untrusted_user_ca/i,
    explanation:
      'Unauthorized User-CA certificate detected in Android user trust store — commonly installed by stalkerware or border MITM proxies.',
    requiresSilentShelter: true,
  },
];

function computeLocalDualDigest(rawText: string) {
  const buf = Buffer.from(rawText, 'utf8');
  const sha512Hex = crypto
    .createHash('sha512')
    .update('SYZYGY-CITIZEN-CLI-V1-SHA2:')
    .update(buf)
    .digest('hex');
  const sha3_512Hex = crypto
    .createHash('sha3-512')
    .update('SYZYGY-CITIZEN-CLI-V1-SHA3:')
    .update(buf)
    .digest('hex');
  return {
    algorithm: 'SHA-512||SHA3-512' as const,
    sha512Hex,
    sha3_512Hex,
    combinedHex: `${sha512Hex}${sha3_512Hex}`,
  };
}

function detectPlatform(rawText: string, hint: CitizenPlatformHint): 'ios' | 'android' | 'mixed' {
  if (hint === 'ios') return 'ios';
  if (hint === 'android') return 'android';
  const hasIos = /Shutdown\.log|DataUsage\.sqlite|BlastDoor|\/private\/var\/|lockdownd|com\.apple\./i.test(rawText);
  const hasAndroid =
    /dumpsys|AndroidQF|BIND_ACCESSIBILITY_SERVICE|BIND_DEVICE_ADMIN|cacerts-added|package:|com\.android\./i.test(
      rawText,
    );
  if (hasIos && hasAndroid) return 'mixed';
  if (hasAndroid) return 'android';
  return 'ios';
}

/**
 * Analyzes local raw text or structured JSON exports from iOS (`sysdiagnose`, `Shutdown.log`)
 * or Android (`AndroidQF`, `dumpsys`, Accessibility/User-CA dumps) 100% offline.
 */
export function analyzeCitizenExport(
  rawInput: string | Record<string, unknown>,
  platformHint: CitizenPlatformHint = 'auto',
): CitizenVerificationReport {
  const rawText = typeof rawInput === 'string' ? rawInput : JSON.stringify(rawInput, null, 2);
  let parsedObj: Record<string, unknown> | null = null;
  if (typeof rawInput === 'object' && rawInput !== null) {
    parsedObj = rawInput;
  } else {
    try {
      const candidate = JSON.parse(rawText);
      if (candidate && typeof candidate === 'object') {
        parsedObj = candidate as Record<string, unknown>;
      }
    } catch {
      parsedObj = null;
    }
  }

  const findings: CitizenForensicFinding[] = [];
  const seenIds = new Set<string>();
  const pushFinding = (f: CitizenForensicFinding) => {
    if (!seenIds.has(f.id)) {
      seenIds.add(f.id);
      findings.push(f);
    }
  };

  // 1. Core 2025–2026 Spyware, Anti-Forensic & Physical Extraction Rules
  for (const rule of CORE_DETECTION_RULES) {
    const match = rawText.match(rule.pattern);
    if (match) {
      pushFinding({
        id: rule.id,
        platform: rule.platform,
        category: rule.category,
        severity: rule.severity,
        threatFamily: rule.threatFamily,
        cves: rule.cves,
        matchedIndicator: match[0],
        explanation: rule.explanation,
        requiresSilentShelter: rule.requiresSilentShelter,
      });
    }
  }

  // 2. 36-Family Android Stalkerware Signature Catalog (33+)
  for (const sig of ANDROID_STALKERWARE_SIGNATURES) {
    const match = rawText.match(sig.pattern);
    if (match) {
      pushFinding({
        id: `STALKERWARE-FAMILY-${sig.family.toUpperCase().replace(/[^A-Z0-9]+/g, '_')}`,
        platform: 'android',
        category: 'STALKERWARE',
        severity: 'CRITICAL',
        threatFamily: `Android Stalkerware (${sig.family})`,
        cves: ['STALKERWARE-COMMERCIAL-IMPLANT'],
        matchedIndicator: match[0],
        explanation: `Matched known commercial stalkerware family "${sig.family}" from the 36-family citizen protection catalog.`,
        requiresSilentShelter: true,
      });
    }
  }

  // 3. Behavioral Android Stalkerware Heuristic (Accessibility + DeviceAdmin / Hidden Launcher / NotificationListener)
  const hasAccessibility = /BIND_ACCESSIBILITY_SERVICE|enabled_accessibility_services/i.test(rawText);
  const hasDeviceAdminOrHidden =
    /BIND_DEVICE_ADMIN|COMPONENT_ENABLED_STATE_DISABLED|HIDDEN_LAUNCHER|BIND_NOTIFICATION_LISTENER_SERVICE/i.test(
      rawText,
    );
  const structuredAccessibilityAbuse =
    Array.isArray(parsedObj?.accessibilityServices) &&
    parsedObj.accessibilityServices.length > 0 &&
    (Boolean(parsedObj?.hiddenLauncherApps) ||
      (Array.isArray(parsedObj?.deviceAdmins) && parsedObj.deviceAdmins.length > 0) ||
      (Array.isArray(parsedObj?.userCaCerts) && parsedObj.userCaCerts.length > 0));

  if ((hasAccessibility && hasDeviceAdminOrHidden) || structuredAccessibilityAbuse) {
    pushFinding({
      id: 'HEURISTIC-ANDROID-STALKERWARE-ACCESSIBILITY',
      platform: 'android',
      category: 'STALKERWARE',
      severity: 'CRITICAL',
      threatFamily: 'Android Stalkerware Behavioral Heuristic (Accessibility + Stealth Admin)',
      cves: ['STALKERWARE-ACCESSIBILITY-ABUSE', 'STALKERWARE-DEVICE-ADMIN'],
      matchedIndicator: 'BIND_ACCESSIBILITY_SERVICE + DeviceAdmin/HiddenLauncher/UserCA',
      explanation:
        'Non-system Android application combines Accessibility Service keylogging/screen-reading with Device Admin lock or hidden launcher icon.',
      requiresSilentShelter: true,
    });
  }

  // 4. Structured AndroidQF User-CA check
  if (Array.isArray(parsedObj?.userCaCerts) && parsedObj.userCaCerts.length > 0) {
    pushFinding({
      id: 'STRUCTURED-ANDROID-USER-CA',
      platform: 'android',
      category: 'STALKERWARE',
      severity: 'HIGH',
      threatFamily: 'Android Unauthorized User-CA Certificate',
      cves: ['STALKERWARE-USER-CA-MITM'],
      matchedIndicator: String(parsedObj.userCaCerts[0]),
      explanation: `${parsedObj.userCaCerts.length} user-installed CA certificate(s) found in AndroidQF export; can enable covert HTTPS interception.`,
      requiresSilentShelter: true,
    });
  }

  // 5. Structured iOS 26 Shutdown.log boot-epoch gap check
  if (
    typeof parsedObj?.osAnalyticsBootCount === 'number' &&
    typeof parsedObj?.shutdownLogBootCount === 'number' &&
    parsedObj.osAnalyticsBootCount > parsedObj.shutdownLogBootCount + 1
  ) {
    pushFinding({
      id: 'STRUCTURED-IOS26-SHUTDOWN-GAP',
      platform: 'ios',
      category: 'ANTI_FORENSIC',
      severity: 'CRITICAL',
      threatFamily: 'iOS 26 Shutdown.log Overwrite / Truncation',
      cves: ['IOS26-SHUTDOWNLOG-ROTATION-GAP'],
      matchedIndicator: `osAnalyticsBootCount=${parsedObj.osAnalyticsBootCount} vs shutdownLogBootCount=${parsedObj.shutdownLogBootCount}`,
      explanation:
        'Discrepancy between OSAnalytics reboot counter and Shutdown.log entries indicates anti-forensic log truncation or overwrite.',
      requiresSilentShelter: false,
    });
  }

  const stalkerwareDetected = findings.some((f) => f.requiresSilentShelter || f.category === 'STALKERWARE');
  const silentShelterHold = stalkerwareDetected;
  const autoDeleteBlocked = stalkerwareDetected;

  const riskScore =
    findings.length === 0
      ? 0
      : Math.min(
          100,
          findings.reduce(
            (acc, item) => acc + (item.severity === 'CRITICAL' ? 45 : item.severity === 'HIGH' ? 30 : 15),
            10,
          ),
        );

  const verdict: CitizenVerificationReport['verdict'] =
    findings.length === 0
      ? 'CLEAN_NO_INDICATORS_FOUND'
      : stalkerwareDetected
        ? 'STALKERWARE_DETECTED_SILENT_SHELTER_HOLD'
        : 'SPYWARE_OR_TAMPER_INDICATORS_DETECTED';

  const recommendedNextSteps: string[] =
    findings.length === 0
      ? [
          'No spyware or stalkerware indicators matched in this export.',
          'Keep iOS 26 Lockdown Mode or Android 16 Advanced Protection / GrapheneOS enabled and 2G cellular radio disabled.',
          'Store the SHA-512||SHA3-512 digest below as your clean baseline for future checks.',
        ]
      : stalkerwareDetected
        ? [
            'DO NOT uninstall, disable, or factory-reset the suspected device yet (SILENT-SHELTER hold active).',
            'Use a separate unmonitored device to contact a domestic-violence advocate or legal aid.',
            'Preserve this verification report and its SHA-512||SHA3-512 digest for FRE 902(14) / EU eIDAS 2.0 legal documentation.',
            'Only remediate the device once physical safety, a clean secondary phone, and legal evidence export are confirmed.',
          ]
        : [
            'Place the device in Airplane Mode or a Faraday sleeve immediately and stop using it for banking/2FA.',
            'Preserve the unmodified sysdiagnose/AndroidQF export and its SHA-512||SHA3-512 digest for forensic counsel.',
            'Rotate passwords and passkeys exclusively from a separate clean device.',
          ];

  return {
    schema: 'SYZYGY-CITIZEN-MVT-CLI-V1',
    offlineZeroTelemetryVerified: true,
    analyzedAtIso: new Date().toISOString(),
    detectedPlatform: detectPlatform(rawText, platformHint),
    inputBytes: Buffer.byteLength(rawText, 'utf8'),
    evidenceDualDigest: computeLocalDualDigest(rawText),
    verdict,
    riskScore,
    findingsCount: findings.length,
    findings,
    stalkerwareDetected,
    silentShelterHold,
    autoDeleteBlocked,
    safetyBanner: silentShelterHold ? SILENT_SHELTER_BANNER : null,
    helplines: SILENT_SHELTER_HELPLINES,
    recommendedNextSteps,
  };
}

export function analyzeCitizenExportFile(
  filePath: string,
  platformHint: CitizenPlatformHint = 'auto',
): CitizenVerificationReport {
  const raw = fs.readFileSync(filePath, 'utf8');
  return analyzeCitizenExport(raw, platformHint);
}

// ============================================================================
// Offline Statutory Notice Templates (US TAKE IT DOWN S.146 & EU GDPR/DSA)
// ============================================================================

export interface StatutoryNoticeOptions {
  jurisdiction: 'us' | 'eu';
  subjectName?: string;
  targetPlatformOrBroker?: string;
  offendingUrlsOrIdentifiers?: string[];
  pdqHashHex?: string;
  evidenceDualDigestHex?: string;
}

export interface GeneratedStatutoryNotice {
  readonly jurisdiction: 'us' | 'eu';
  readonly statuteTitle: string;
  readonly statutorySla: string;
  readonly standaloneReferenceEntity: 'Syzygy Defense, Inc.' | 'Syzygy Holdings B.V.';
  readonly generatedAtIso: string;
  readonly zeroMediaUploaded: true;
  readonly noticeText: string;
}

export function generateOfflineStatutoryNotice(
  options: StatutoryNoticeOptions,
): GeneratedStatutoryNotice {
  const subjectName = (options.subjectName ?? '').trim() || '[FULL LEGAL NAME OR AUTHORIZED REPRESENTATIVE]';
  const target = (options.targetPlatformOrBroker ?? '').trim() || '[TARGET PLATFORM / HOSTING PROVIDER / DATA BROKER]';
  const urls =
    Array.isArray(options.offendingUrlsOrIdentifiers) && options.offendingUrlsOrIdentifiers.length > 0
      ? options.offendingUrlsOrIdentifiers
      : ['[INSERT EXACT URL(S) OR RECORD IDENTIFIER(S)]'];
  const pdqHash = (options.pdqHashHex ?? '').trim() || '[OPTIONAL LOCAL STOPNCII PDQ-256 HASH — DO NOT ATTACH MEDIA]';
  const evidenceHash = (options.evidenceDualDigestHex ?? '').trim() || '[OPTIONAL LOCAL SHA-512||SHA3-512 DIGEST]';
  const issuedDate = new Date().toISOString().slice(0, 10);

  if (options.jurisdiction === 'us') {
    const noticeText = [
      '========================================================================',
      'STATUTORY REMOVAL NOTICE — US TAKE IT DOWN ACT (S.146, PUB. L. 119-12)',
      '47 U.S.C. §223a · FTC SECTION 3 MANDATORY 48-HOUR REMOVAL DUTY',
      'ENFORCEMENT STATUS: LIVE SINCE MAY 19, 2026',
      '========================================================================',
      `Date Issued                  : ${issuedDate}`,
      `To (Covered Platform)        : ${target}`,
      `Affected Individual / Agent  : ${subjectName}`,
      `Reference Framework          : @syzygy-pqc/citizen-mvt-cli (Standalone US Entity: Syzygy Defense, Inc.)`,
      `Mandatory Statutory Deadline : 48 HOURS from receipt of this notice`,
      '',
      '1. FORMAL STATUTORY DEMAND FOR REMOVAL:',
      `Pursuant to the US TAKE IT DOWN Act (S.146, Pub. L. 119-12, enforceable by the US Federal Trade Commission live since May 19, 2026), ${subjectName} formally notifies ${target} that non-consensual authentic or AI-generated intimate visual depiction(s) of the identifiable individual are hosted or accessible at the specific location(s) below.`,
      '',
      '2. SPECIFIC LOCATION(S) / IDENTIFIER(S):',
      ...urls.map((u, idx) => `   ${idx + 1}. ${u}`),
      '',
      '3. ZERO-UPLOAD PERCEPTUAL HASH & FORENSIC INTEGRITY REFERENCE:',
      `   Local StopNCII PDQ-256 Hash : ${pdqHash}`,
      `   Local Dual-Hash Digest      : ${evidenceHash}`,
      '   (Zero intimate media files are attached or transmitted with this notice.)',
      '',
      '4. MANDATORY PLATFORM DUTIES UNDER S.146:',
      '   (a) Remove the notified intimate visual depiction(s) as soon as possible, and NO LATER THAN 48 HOURS after receiving this notice.',
      '   (b) Make reasonable efforts to identify and remove any known identical copies of the depiction(s).',
      '   (c) Preserve relevant account/upload metadata for lawful subpoena or FRE 902(14) evidentiary proceedings.',
      '',
      '5. GOOD-FAITH DECLARATION:',
      'I declare in good faith that the depiction(s) identified above were published without consent and that the information in this notice is accurate.',
      '',
      `Signature: ${subjectName}`,
      `Date: ${issuedDate}`,
    ].join('\n');

    return {
      jurisdiction: 'us',
      statuteTitle: 'US TAKE IT DOWN Act (S.146, Pub. L. 119-12 — FTC Sec. 3 Live May 19, 2026)',
      statutorySla: '48 Hours Mandatory Removal',
      standaloneReferenceEntity: 'Syzygy Defense, Inc.',
      generatedAtIso: new Date().toISOString(),
      zeroMediaUploaded: true,
      noticeText,
    };
  }

  const noticeText = [
    '========================================================================',
    'STATUTORY ERASURE & ILLEGAL-CONTENT REMOVAL NOTICE',
    'EU GDPR ARTICLE 17 (RIGHT TO ERASURE) & EU DSA ARTICLE 16 (REG. 2022/2065)',
    '========================================================================',
    `Date Issued                  : ${issuedDate}`,
    `To (Controller / Platform)   : ${target}`,
    `Data Subject / Notifier      : ${subjectName}`,
    `Reference Framework          : @syzygy-pqc/citizen-mvt-cli (Standalone EU Entity: Syzygy Holdings B.V.)`,
    `Statutory Deadlines          : EU DSA Art. 16 Prompt Action (24h Priority NCII) / GDPR Art. 12(3) Max 30 Days`,
    '',
    '1. FORMAL NOTICE UNDER EU DSA ARTICLE 16 & GDPR ARTICLE 17(1):',
    `Pursuant to Article 16 of Regulation (EU) 2022/2065 (Digital Services Act) and Articles 17(1), 19, and 21 of Regulation (EU) 2016/679 (GDPR), ${subjectName} formally demands the immediate removal, de-indexing, erasure, and suppression of the unlawful personal data, residential/biometric records, or non-consensual content located at:`,
    '',
    '2. EXACT URL(S) / DATA-BROKER RECORD IDENTIFIER(S):',
    ...urls.map((u, idx) => `   ${idx + 1}. ${u}`),
    '',
    '3. CRYPTOGRAPHIC EVIDENCE REFERENCE (EU eIDAS 2.0 COMPATIBLE):',
    `   Local StopNCII PDQ-256 Hash : ${pdqHash}`,
    `   Local Dual-Hash Digest      : ${evidenceHash}`,
    '',
    '4. REQUIRED STATUTORY CONFIRMATION:',
    '   (a) Confirm erasure and suppression-list addition in writing without undue delay.',
    '   (b) Under EU DSA Art. 17, provide a clear Statement of Reasons confirming action taken.',
    '   (c) Under GDPR Art. 19, communicate this erasure to each downstream recipient to whom the data was disclosed.',
    '   Failure to comply will be escalated to the competent EU Data Protection Authority (e.g., Dutch AP / EDPB) and national Digital Services Coordinator.',
    '',
    `Respectfully submitted,\n${subjectName}\nDate: ${issuedDate}`,
  ].join('\n');

  return {
    jurisdiction: 'eu',
    statuteTitle: 'EU GDPR Article 17 & EU Digital Services Act (DSA) Article 16',
    statutorySla: '24h Priority DSA Notice / 30 Days Max GDPR Art. 17',
    standaloneReferenceEntity: 'Syzygy Holdings B.V.',
    generatedAtIso: new Date().toISOString(),
    zeroMediaUploaded: true,
    noticeText,
  };
}
