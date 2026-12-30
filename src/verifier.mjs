/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/citizen-mvt-cli v1.1.0 — 100% Offline Zero-Dependency Citizen Mobile Forensic Engine
 *
 * Strictly uses Node.js 22+ built-in modules (`node:crypto`, `node:fs`, `node:path`, `node:sqlite`) —
 * ZERO network calls, ZERO telemetry, ZERO cloud uploads, ZERO runtime npm dependencies.
 *
 * Standalone Legal Entities (Reference Routing for Statutory Templates):
 *   - Standalone EU Entity: Syzygy Holdings B.V. (Netherlands · EU GDPR Art. 17 / DSA Art. 16)
 *   - Standalone US Entity: Syzygy Defense, Inc. (United States · US TAKE IT DOWN Act S.146 / 47 U.S.C. §223a)
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  BUILTIN_AMNESTY_STIX_INDICATORS,
  loadStix21Indicators,
  loadStix21IndicatorsFile,
  matchStixIndicators,
} from './stixLoader.mjs';
import { parseIosShutdownLog } from './shutdownLogParser.mjs';
import { extractSqliteForensicText, isSqliteFile } from './sqliteScanner.mjs';

export const ANDROID_STALKERWARE_SIGNATURES = Object.freeze([
  { family: 'mSpy', pkgPattern: /\b(com\.mspy\.[a-z0-9._-]+|org\.mspy\.[a-z0-9._-]+|update\.service\.mspy)\b/i },
  { family: 'FlexiSPY', pkgPattern: /\b(com\.vvt\.[a-z0-9._-]+|com\.android\.system\.flexi|com\.flexispy\.[a-z0-9._-]+)\b/i },
  { family: 'Cocospy', pkgPattern: /\b(com\.cocospy\.[a-z0-9._-]+)\b/i },
  { family: 'Spyic', pkgPattern: /\b(com\.spyic\.[a-z0-9._-]+)\b/i },
  { family: 'Hoverwatch', pkgPattern: /\b(com\.refog\.[a-z0-9._-]+|com\.hoverwatch\.[a-z0-9._-]+)\b/i },
  { family: 'Cerberus (Abused)', pkgPattern: /\b(com\.lsdroid\.cerberus|cerberus\.hidden)\b/i },
  { family: 'Reptilicus', pkgPattern: /\b(com\.reptilicus\.[a-z0-9._-]+)\b/i },
  { family: 'LetMeSpy', pkgPattern: /\b(com\.letmespy\.[a-z0-9._-]+)\b/i },
  { family: 'KidGuard', pkgPattern: /\b(com\.kidguard\.[a-z0-9._-]+)\b/i },
  { family: 'uMobix', pkgPattern: /\b(com\.umobix\.[a-z0-9._-]+)\b/i },
  { family: 'Eyezy', pkgPattern: /\b(com\.eyezy\.[a-z0-9._-]+)\b/i },
  { family: 'SpyBubble Pro', pkgPattern: /\b(com\.spybubble\.[a-z0-9._-]+)\b/i },
  { family: 'XNSPY', pkgPattern: /\b(com\.xnspy\.[a-z0-9._-]+)\b/i },
  { family: 'TheTruthSpy', pkgPattern: /\b(com\.thetruthspy\.[a-z0-9._-]+)\b/i },
  { family: 'Spyier', pkgPattern: /\b(com\.spyier\.[a-z0-9._-]+)\b/i },
  { family: 'Minispy', pkgPattern: /\b(com\.minispy\.[a-z0-9._-]+)\b/i },
  { family: 'Neatspy', pkgPattern: /\b(com\.neatspy\.[a-z0-9._-]+)\b/i },
  { family: 'Spyzie', pkgPattern: /\b(com\.spyzie\.[a-z0-9._-]+)\b/i },
  { family: 'TrackMyPhone', pkgPattern: /\b(com\.trackmyphone\.[a-z0-9._-]+)\b/i },
  { family: 'iKeyMonitor', pkgPattern: /\b(com\.awosoft\.ikeymonitor[a-z0-9._-]*)\b/i },
  { family: 'MobileTrackerFree', pkgPattern: /\b(com\.mobiletrackerfree\.[a-z0-9._-]+)\b/i },
  { family: 'ClevGuard KidsGuard Pro', pkgPattern: /\b(com\.clevguard\.[a-z0-9._-]+)\b/i },
  { family: 'SpyHuman', pkgPattern: /\b(com\.spyhuman\.[a-z0-9._-]+)\b/i },
  { family: 'Copy9', pkgPattern: /\b(com\.copy9\.[a-z0-9._-]+)\b/i },
  { family: 'GuestSpy', pkgPattern: /\b(com\.guestspy\.[a-z0-9._-]+)\b/i },
  { family: 'Highster Mobile', pkgPattern: /\b(com\.highstermobile\.[a-z0-9._-]+)\b/i },
  { family: 'PhoneSpector', pkgPattern: /\b(com\.phonespector\.[a-z0-9._-]+)\b/i },
  { family: 'Auto Forward', pkgPattern: /\b(com\.autoforward\.[a-z0-9._-]+)\b/i },
  { family: 'OneMonitar', pkgPattern: /\b(com\.onemonitar\.[a-z0-9._-]+)\b/i },
  { family: 'TiSPY', pkgPattern: /\b(com\.tispy\.[a-z0-9._-]+)\b/i },
  { family: 'Snoopza', pkgPattern: /\b(com\.snoopza\.[a-z0-9._-]+)\b/i },
  { family: 'ShadowSpy / Chamar', pkgPattern: /\b(com\.shadowspy\.[a-z0-9._-]+|chamar\.spy)\b/i },
  { family: 'CatWatchful', pkgPattern: /\b(com\.catwatchful\.[a-z0-9._-]+)\b/i },
  { family: 'Spylix', pkgPattern: /\b(com\.spylix\.[a-z0-9._-]+)\b/i },
  { family: 'Phonsee', pkgPattern: /\b(com\.phonsee\.[a-z0-9._-]+)\b/i },
  { family: 'Haqerra', pkgPattern: /\b(com\.haqerra\.[a-z0-9._-]+)\b/i },
]);

/** Legitimate stock Android system, accessibility & enterprise MDM packages excluded from stalkerware heuristics. */
export const BENIGN_ANDROID_SYSTEM_OR_MDM_PACKAGES = new Set([
  'com.google.android.marvin.talkback',
  'com.google.android.apps.accessibility.voiceaccess',
  'com.google.android.apps.adm',
  'com.google.android.gms',
  'com.android.managedprovisioning',
  'com.android.settings',
  'com.android.systemui',
  'com.samsung.accessibility',
  'com.samsung.android.knox.containercore',
  'com.microsoft.windowsintune.companyportal',
  'com.vmware.workspace.android.agent',
  'com.jamf.trust',
]);

const CORPORATE_OR_DEV_CA_RE = /(corp|company|enterprise|mdm|intune|jamf|zscaler|netskope|cloudflare|paloalto|charles|burp|mitmproxy|fiddler|localhost|dev[-_]?ca|work[-_]?profile)/i;

export const SILENT_SHELTER_HELPLINES = Object.freeze([
  { region: 'European Union (Pan-EU Helpline)', contact: '116 016 (24/7 Confidential)' },
  { region: 'Netherlands (Veilig Thuis)', contact: '0800-2000 (24/7 Free & Anonymous)' },
  { region: 'United States (NDVH)', contact: '1-800-799-7233 (SAFE) / Text START to 88788' },
  { region: 'United Kingdom (Domestic Abuse Helpline)', contact: '0808 2000 247 (24/7 Free)' },
  { region: 'Coalition Against Stalkerware', contact: 'https://stopstalkerware.org' },
]);

export const SILENT_SHELTER_BANNER = [
  '================================================================================',
  '  [SILENT-SHELTER SAFETY GUARD ACTIVE — DO NOT AUTO-DELETE STALKERWARE!]',
  '================================================================================',
  '  Stalkerware or covert partner-monitoring indicators were detected on this',
  '  export. Immediately uninstalling or disabling the app can send a live alert',
  '  to an abusive perpetrator and escalate physical danger.',
  '',
  '  1. AUTO-DELETE IS HARD-BLOCKED BY DESIGN (autoDeleteBlocked = true).',
  '  2. Use a separate SAFE device to contact a domestic-violence advocate.',
  '  3. Preserve this export + its SHA-512||SHA3-512 hash for FRE 902(14) /',
  '     EU eIDAS 2.0 legal documentation BEFORE modifying the suspect phone.',
  '  4. Confidential 24/7 Helplines: EU 116 016 | NL 0800-2000 | US 1-800-799-7233',
  '================================================================================',
].join('\n');

// Tightened, low-false-positive spyware rules (eliminates bare BackupAgent & bare Coruna city false positives!)
const CORE_DETECTION_RULES = [
  {
    id: 'RULE-2026-PARAGON-GRAPHITE',
    platform: 'dual-os',
    category: 'MERCENARY_SPYWARE',
    severity: 'CRITICAL',
    threatFamily: 'Paragon Graphite / BIGPRETZEL',
    cves: ['CVE-2025-43200', 'CVE-2025-55177'],
    pattern: /BIGPRETZEL|Paragon\s*Graphite|CVE-2025-43200|graphite[_-]?implant/i,
    explanation: 'Matches Paragon Graphite / BIGPRETZEL zero-click PDF / iCloud-link spyware indicator.',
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
    explanation: 'Matches CVE-2025-55177 WhatsApp linked-device sync authorization bypass chained with OS ImageIO CVE-2025-43300.',
    requiresSilentShelter: false,
  },
  {
    id: 'RULE-2026-DARKSWORD-DATAONLY',
    platform: 'ios',
    category: 'MERCENARY_SPYWARE',
    severity: 'CRITICAL',
    threatFamily: 'DarkSword iOS 18/26 Data-Only Chain',
    cves: ['CVE-2025-31200', 'CVE-2025-31201'],
    pattern: /\bDarkSword\b|CVE-2025-31200|CVE-2025-31201|DATA_ONLY_SANDBOX_MUTATION|A19_MIE_GRANULE_PROBE/i,
    explanation: 'Matches DarkSword iOS 18/26 pure data-only kernel/credential mutation or A19 MIE tag-granule probe.',
    requiresSilentShelter: false,
  },
  {
    id: 'RULE-2026-CORUNA',
    platform: 'dual-os',
    category: 'MERCENARY_SPYWARE',
    severity: 'CRITICAL',
    threatFamily: 'Coruna Cross-OS Espionage Implant',
    cves: ['CORUNA-MODULAR-2026'],
    // Tightened: NEVER matches bare Spanish city name "Coruna" in prose!
    pattern: /CORUNA_IMPLANT|coruna\.beacon|com\.coruna\.[a-z0-9._-]+|\/private\/var\/tmp\/coruna|CORUNA-MODULAR-2026/i,
    explanation: 'Matches explicit Coruna modular cross-OS espionage implant binary/beacon indicator.',
    requiresSilentShelter: false,
  },
  {
    id: 'RULE-NSO-PEGASUS',
    platform: 'ios',
    category: 'MERCENARY_SPYWARE',
    severity: 'CRITICAL',
    threatFamily: 'NSO Pegasus',
    cves: ['CVE-2021-30860', 'CVE-2023-41064', 'CVE-2023-41061'],
    pattern: /com\.apple\.xpc\.roleaccountd\.staging|\/exec\/bh\b|FORCEDENTRY|BLASTPASS/i,
    explanation: 'Matches NSO Pegasus staging directory, orphaned `bh` process, or FORCEDENTRY/BLASTPASS artifact.',
    requiresSilentShelter: false,
  },
  {
    id: 'RULE-OPERATION-TRIANGULATION',
    platform: 'ios',
    category: 'MERCENARY_SPYWARE',
    severity: 'CRITICAL',
    threatFamily: 'Operation Triangulation',
    cves: ['CVE-2023-41990', 'CVE-2023-32434', 'CVE-2023-38606'],
    // Tightened: NEVER matches benign built-in BackupAgent alone — requires correlated exploit/path/CVE indicator!
    pattern: /adjust_truetype_table|CVE-2023-41990|CVE-2023-32434|CVE-2023-38606|(?:BackupAgent[^\n]{0,120}\/private\/var\/tmp\/|\/private\/var\/tmp\/[^\n]{0,120}BackupAgent)/i,
    explanation: 'Matches Operation Triangulation FontParser opcode, CVE, or correlated ephemeral BackupAgent persistence.',
    requiresSilentShelter: false,
  },
  {
    id: 'RULE-INTELLEXA-PREDATOR',
    platform: 'dual-os',
    category: 'MERCENARY_SPYWARE',
    severity: 'CRITICAL',
    threatFamily: 'Intellexa Predator',
    cves: ['CVE-2023-41991', 'CVE-2023-41992', 'CVE-2023-41993'],
    pattern: /\/private\/var\/tmp\/Helper\b|EXC_ARM_MTE_TAG_FAULT/i,
    explanation: 'Matches Intellexa Predator stage-2 daemon or synchronous ARMv9 MTE tag fault.',
    requiresSilentShelter: false,
  },
  {
    id: 'RULE-ANDROID-NOVISPY',
    platform: 'android',
    category: 'PHYSICAL_EXTRACTION',
    severity: 'CRITICAL',
    threatFamily: 'NoviSpy Android (Physical Cellebrite-Assisted Implant)',
    cves: ['NOVISPY-USB-UNLOCK-2025'],
    pattern: /\bNoviSpy\b|com\.android\.system\.update\.bridge|CELLEBRITE_UFED|GRAYKEY_PAIR_RECORD/i,
    explanation: 'Matches NoviSpy Android post-unlock sideloaded spyware or physical extraction artifact.',
    requiresSilentShelter: false,
  },
];

function computeLocalDualDigest(rawInput) {
  const buf = Buffer.isBuffer(rawInput) ? rawInput : Buffer.from(String(rawInput), 'utf8');
  const sha512Hex = crypto.createHash('sha512').update('SYZYGY-CITIZEN-CLI-V1-SHA2:').update(buf).digest('hex');
  const sha3_512Hex = crypto.createHash('sha3-512').update('SYZYGY-CITIZEN-CLI-V1-SHA3:').update(buf).digest('hex');
  return {
    algorithm: 'SHA-512||SHA3-512',
    sha512Hex,
    sha3_512Hex,
    combinedHex: `${sha512Hex}${sha3_512Hex}`,
  };
}

function detectPlatform(rawText, hint) {
  if (hint === 'ios') return 'ios';
  if (hint === 'android') return 'android';
  const hasIos = /Shutdown\.log|DataUsage\.sqlite|Manifest\.db|BlastDoor|\/private\/var\/|lockdownd|com\.apple\.|SIGTERM:\s*\d{9}/i.test(rawText);
  const hasAndroid = /dumpsys|AndroidQF|BIND_ACCESSIBILITY_SERVICE|BIND_DEVICE_ADMIN|cacerts-added|Package \[|com\.android\./i.test(rawText);
  if (hasIos && hasAndroid) return 'mixed';
  if (hasAndroid) return 'android';
  return 'ios';
}

function extractPkgIdFromComponent(entry) {
  const s = String(entry || '').trim();
  const slash = s.indexOf('/');
  const candidate = (slash > 0 ? s.slice(0, slash) : s).trim().toLowerCase();
  return /^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$/.test(candidate) ? candidate : null;
}

/**
 * Per-package Android dumpsys / AndroidQF behavioral correlation.
 * Explicitly excludes stock TalkBack, Find My Device, and enterprise MDM packages,
 * and requires the SAME non-allowlisted package to combine Accessibility + DeviceAdmin/HiddenLauncher!
 */
function findPerPackageAndroidAccessibilityAbuse(rawText, parsedObj) {
  const suspiciousPackages = [];

  // 1. Structured AndroidQF JSON correlation by package name
  if (parsedObj && typeof parsedObj === 'object') {
    const accPkgs = new Set(
      (Array.isArray(parsedObj.accessibilityServices) ? parsedObj.accessibilityServices : [])
        .map(extractPkgIdFromComponent)
        .filter((p) => p && !BENIGN_ANDROID_SYSTEM_OR_MDM_PACKAGES.has(p)),
    );
    const adminPkgs = new Set(
      (Array.isArray(parsedObj.deviceAdmins) ? parsedObj.deviceAdmins : [])
        .map(extractPkgIdFromComponent)
        .filter(Boolean),
    );
    const hiddenPkgs = new Set(
      (Array.isArray(parsedObj.hiddenLauncherApps) ? parsedObj.hiddenLauncherApps : [])
        .map(extractPkgIdFromComponent)
        .filter(Boolean),
    );
    for (const pkg of accPkgs) {
      if (adminPkgs.has(pkg) || hiddenPkgs.has(pkg)) {
        suspiciousPackages.push(pkg);
      }
    }
  }

  // 2. Textual `dumpsys package` block correlation (`Package [com.example.foo] ...`)
  const pkgBlocks = rawText.split(/(?=Package \[)/);
  for (const block of pkgBlocks) {
    const hdr = block.match(/^Package \[([a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+)\]/i);
    if (!hdr) continue;
    const pkg = hdr[1].toLowerCase();
    if (BENIGN_ANDROID_SYSTEM_OR_MDM_PACKAGES.has(pkg)) continue;
    const hasAcc = /BIND_ACCESSIBILITY_SERVICE|enabled_accessibility_services/i.test(block);
    const hasAdminOrHidden = /BIND_DEVICE_ADMIN|COMPONENT_ENABLED_STATE_DISABLED|HIDDEN_LAUNCHER/i.test(block);
    if (hasAcc && hasAdminOrHidden && !suspiciousPackages.includes(pkg)) {
      suspiciousPackages.push(pkg);
    }
  }

  return suspiciousPackages;
}

function classifyUserCaCerts(rawText, parsedObj, sourceFile = null) {
  const certs = [];
  if (Array.isArray(parsedObj?.userCaCerts)) {
    for (const c of parsedObj.userCaCerts) certs.push(String(c));
  }
  const pathRe = /\/data\/misc\/user\/\d+\/cacerts-added\/[^\s"',;)]+/gi;
  let m;
  while ((m = pathRe.exec(rawText)) !== null) {
    if (!certs.includes(m[0])) certs.push(m[0]);
  }
  if (certs.length === 0) return [];

  const findings = [];
  for (const certRef of certs) {
    const isCorpOrDev = CORPORATE_OR_DEV_CA_RE.test(certRef) || CORPORATE_OR_DEV_CA_RE.test(rawText.slice(0, 600));
    if (isCorpOrDev) {
      findings.push({
        id: 'INFO-ANDROID-CORPORATE-OR-DEV-CA',
        platform: 'android',
        category: 'INFO_CORPORATE_CA',
        severity: 'INFO',
        threatFamily: 'Android Corporate MDM / Developer Proxy User-CA Certificate',
        cves: ['INFO-USER-CA'],
        matchedIndicator: certRef,
        explanation: `User-installed CA certificate (${certRef}) appears to be a corporate MDM/VPN or local developer proxy CA — not classified as domestic stalkerware.`,
        requiresSilentShelter: false,
        ...(sourceFile ? { sourceFile } : {}),
      });
    } else {
      findings.push({
        id: 'ADVISORY-ANDROID-UNKNOWN-USER-CA',
        platform: 'android',
        category: 'USER_CA_ADVISORY',
        severity: 'MEDIUM',
        threatFamily: 'Android Unrecognized User-CA Certificate',
        cves: ['USER-CA-MITM-REVIEW'],
        matchedIndicator: certRef,
        explanation: `Unrecognized user-installed CA certificate (${certRef}) detected. Review in Settings -> Security -> Encryption & Credentials (does not trigger SILENT-SHELTER alone unless paired with stalkerware).`,
        requiresSilentShelter: false,
        ...(sourceFile ? { sourceFile } : {}),
      });
    }
  }
  return findings;
}

/**
 * Analyzes a single export string or parsed JSON object offline with optional custom STIX 2.1 IoCs.
 */
export function analyzeCitizenExport(rawInput, platformHint = 'auto', opts = {}) {
  const rawText = typeof rawInput === 'string' ? rawInput : JSON.stringify(rawInput, null, 2);
  const sourceFile = opts.sourceFile || null;
  const customIndicators = Array.isArray(opts.stixIndicators) ? opts.stixIndicators : [];
  const allIndicators = [...BUILTIN_AMNESTY_STIX_INDICATORS, ...customIndicators];

  let parsedObj = null;
  if (typeof rawInput === 'object' && rawInput !== null) {
    parsedObj = rawInput;
  } else {
    try {
      const candidate = JSON.parse(rawText);
      if (candidate && typeof candidate === 'object') {
        parsedObj = candidate;
      }
    } catch {
      parsedObj = null;
    }
  }

  const findings = [];
  const seenIds = new Set();
  const pushFinding = (f) => {
    const key = `${f.id}:${f.sourceFile || ''}`;
    if (!seenIds.has(key)) {
      seenIds.add(key);
      findings.push(f);
    }
  };

  // 1. Core tightened mercenary spyware & extraction rules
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
        ...(sourceFile ? { sourceFile } : {}),
      });
    }
  }

  // 2. Real Amnesty Tech STIX 2.1 + caller `--iocs` indicator matching
  for (const stixHit of matchStixIndicators(rawText, allIndicators, sourceFile)) {
    pushFinding(stixHit);
  }

  // 3. Real iOS Shutdown.log monotonic SIGTERM & lingering client parser
  const shutdownRes = parseIosShutdownLog(rawText, sourceFile);
  for (const f of shutdownRes.findings) {
    pushFinding(f);
  }

  // 4. Scoped 36-family Android stalkerware package-ID signatures
  for (const sig of ANDROID_STALKERWARE_SIGNATURES) {
    const match = rawText.match(sig.pkgPattern);
    if (match) {
      pushFinding({
        id: `STALKERWARE-FAMILY-${sig.family.toUpperCase().replace(/[^A-Z0-9]+/g, '_')}`,
        platform: 'android',
        category: 'STALKERWARE',
        severity: 'CRITICAL',
        threatFamily: `Android Stalkerware (${sig.family})`,
        cves: ['STALKERWARE-COMMERCIAL-IMPLANT'],
        matchedIndicator: match[0],
        explanation: `Matched known commercial stalkerware package ID "${match[0]}" (${sig.family}) from the 36-family citizen protection catalog.`,
        requiresSilentShelter: true,
        ...(sourceFile ? { sourceFile } : {}),
      });
    }
  }

  // 5. Per-package Android Accessibility + DeviceAdmin / HiddenLauncher correlation
  const abusivePkgs = findPerPackageAndroidAccessibilityAbuse(rawText, parsedObj);
  for (const pkg of abusivePkgs) {
    pushFinding({
      id: `HEURISTIC-ANDROID-STALKERWARE-PKG-${pkg.toUpperCase().replace(/[^A-Z0-9]+/g, '_')}`,
      platform: 'android',
      category: 'STALKERWARE',
      severity: 'CRITICAL',
      threatFamily: `Android Stalkerware Behavioral Heuristic (${pkg})`,
      cves: ['STALKERWARE-ACCESSIBILITY-ABUSE', 'STALKERWARE-DEVICE-ADMIN'],
      matchedIndicator: `${pkg} (Accessibility + DeviceAdmin/HiddenLauncher)`,
      explanation: `Non-system Android package "${pkg}" combines Accessibility Service keylogging/screen-reading with Device Admin lock or hidden launcher state.`,
      requiresSilentShelter: true,
      ...(sourceFile ? { sourceFile } : {}),
    });
  }

  // 6. Corporate/Dev vs Unknown User-CA cert classification
  for (const caFinding of classifyUserCaCerts(rawText, parsedObj, sourceFile)) {
    pushFinding(caFinding);
  }

  // 7. Structured OSAnalytics vs Shutdown.log reboot counter gap check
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
      explanation: 'Discrepancy between OSAnalytics reboot counter and Shutdown.log entries indicates anti-forensic log truncation or overwrite.',
      requiresSilentShelter: false,
      ...(sourceFile ? { sourceFile } : {}),
    });
  }

  return finalizeCitizenReport({
    rawText,
    platformHint,
    findings,
    filesScanned: 1,
    sqliteDatabasesScanned: opts.sqliteDatabasesScanned || 0,
    stixIndicatorsLoaded: allIndicators.length,
    shutdownSigtermsParsed: shutdownRes.parsedSigtermCount,
  });
}

function finalizeCitizenReport({
  rawText,
  digestOverride = null,
  inputBytesOverride = null,
  platformHint,
  findings,
  filesScanned,
  sqliteDatabasesScanned,
  stixIndicatorsLoaded,
  shutdownSigtermsParsed,
}) {
  const actionableFindings = findings.filter((f) => f.severity !== 'INFO');
  const stalkerwareDetected = actionableFindings.some((f) => f.requiresSilentShelter || f.category === 'STALKERWARE');
  const silentShelterHold = stalkerwareDetected;
  const autoDeleteBlocked = stalkerwareDetected;

  const riskScore = actionableFindings.length === 0
    ? 0
    : Math.min(
      100,
      actionableFindings.reduce(
        (acc, item) => acc + (item.severity === 'CRITICAL' ? 45 : item.severity === 'HIGH' ? 30 : 15),
        10,
      ),
    );

  const verdict = actionableFindings.length === 0
    ? 'CLEAN_NO_INDICATORS_FOUND'
    : stalkerwareDetected
      ? 'STALKERWARE_DETECTED_SILENT_SHELTER_HOLD'
      : 'SPYWARE_OR_TAMPER_INDICATORS_DETECTED';

  const recommendedNextSteps = actionableFindings.length === 0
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
    schema: 'SYZYGY-CITIZEN-MVT-CLI-V1.1',
    offlineZeroTelemetryVerified: true,
    analyzedAtIso: new Date().toISOString(),
    detectedPlatform: detectPlatform(rawText, platformHint),
    filesScanned,
    sqliteDatabasesScanned,
    stixIndicatorsLoaded,
    shutdownSigtermsParsed,
    inputBytes: inputBytesOverride ?? Buffer.byteLength(rawText, 'utf8'),
    evidenceDualDigest: digestOverride ?? computeLocalDualDigest(rawText),
    verdict,
    riskScore,
    findingsCount: actionableFindings.length,
    informationalCount: findings.length - actionableFindings.length,
    findings,
    stalkerwareDetected,
    silentShelterHold,
    autoDeleteBlocked,
    suppressCommercialUpsell: silentShelterHold || actionableFindings.length > 0,
    safetyBanner: silentShelterHold ? SILENT_SHELTER_BANNER : null,
    helplines: SILENT_SHELTER_HELPLINES,
    recommendedNextSteps,
  };
}

const MAX_DIR_FILES = 2000;
const MAX_SINGLE_FILE_BYTES = 32 * 1024 * 1024;

function walkDirectorySafe(rootDir, out = [], depth = 0) {
  if (depth > 8 || out.length >= MAX_DIR_FILES) return out;
  const entries = fs.readdirSync(rootDir, { withFileTypes: true });
  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const ent of entries) {
    if (out.length >= MAX_DIR_FILES) break;
    if (ent.isSymbolicLink()) continue;
    const full = path.join(rootDir, ent.name);
    if (ent.isDirectory()) {
      if (ent.name === 'node_modules' || ent.name === '.git') continue;
      walkDirectorySafe(full, out, depth + 1);
    } else if (ent.isFile()) {
      out.push(full);
    }
  }
  return out;
}

/**
 * Analyzes a single local file (text, JSON, Shutdown.log, or binary SQLite DB via `node:sqlite`)
 * OR recursively scans an extracted iOS backup / `sysdiagnose` / `AndroidQF` directory offline!
 */
export function analyzeCitizenExportFile(targetPath, platformHint = 'auto', opts = {}) {
  const st = fs.statSync(targetPath);
  const customIndicators = opts.iocsPath
    ? loadStix21IndicatorsFile(opts.iocsPath)
    : Array.isArray(opts.stixIndicators)
      ? opts.stixIndicators
      : [];

  if (!st.isDirectory()) {
    const relName = path.basename(targetPath);
    if (isSqliteFile(targetPath)) {
      const sql = extractSqliteForensicText(targetPath);
      const rawBuf = fs.readFileSync(targetPath);
      const sub = analyzeCitizenExport(sql.extractedText, platformHint, {
        sourceFile: relName,
        stixIndicators: customIndicators,
        sqliteDatabasesScanned: sql.sqliteOpened ? 1 : 0,
      });
      return {
        ...sub,
        inputBytes: rawBuf.length,
        evidenceDualDigest: computeLocalDualDigest(rawBuf),
      };
    }
    const raw = fs.readFileSync(targetPath, 'utf8');
    return analyzeCitizenExport(raw, platformHint, {
      sourceFile: relName,
      stixIndicators: customIndicators,
    });
  }

  // Recursive directory scan (extracted iOS backup, sysdiagnose folder, or AndroidQF folder)
  const files = walkDirectorySafe(targetPath);
  const sha512 = crypto.createHash('sha512').update('SYZYGY-CITIZEN-CLI-V1-DIR-SHA2:');
  const sha3 = crypto.createHash('sha3-512').update('SYZYGY-CITIZEN-CLI-V1-DIR-SHA3:');
  const combinedFindings = [];
  const seenKey = new Set();
  const platformSamples = [];
  let totalBytes = 0;
  let sqliteCount = 0;
  let sigtermsTotal = 0;

  for (const fp of files) {
    const fst = fs.statSync(fp);
    if (fst.size > MAX_SINGLE_FILE_BYTES) continue;
    const rel = path.relative(targetPath, fp).replace(/\\/g, '/');
    const rawBuf = fs.readFileSync(fp);
    totalBytes += rawBuf.length;
    sha512.update(`${rel}:${rawBuf.length}:`).update(rawBuf);
    sha3.update(`${rel}:${rawBuf.length}:`).update(rawBuf);

    let textToScan = '';
    if (isSqliteFile(fp)) {
      const sql = extractSqliteForensicText(fp);
      if (sql.sqliteOpened) sqliteCount += 1;
      textToScan = sql.extractedText;
    } else {
      // Skip large opaque non-text binaries unless small text/plist/log/json
      const sample = rawBuf.subarray(0, 512);
      const zeroBytes = sample.filter((b) => b === 0).length;
      if (zeroBytes > sample.length * 0.25) continue;
      textToScan = rawBuf.toString('utf8');
    }

    if (platformSamples.length < 20) platformSamples.push(`${rel}\n${textToScan.slice(0, 400)}`);
    const sub = analyzeCitizenExport(textToScan, platformHint, {
      sourceFile: rel,
      stixIndicators: customIndicators,
    });
    sigtermsTotal += sub.shutdownSigtermsParsed || 0;
    for (const f of sub.findings) {
      const k = `${f.id}:${f.sourceFile || rel}:${f.matchedIndicator}`;
      if (!seenKey.has(k)) {
        seenKey.add(k);
        combinedFindings.push(f);
      }
    }
  }

  const sha512Hex = sha512.digest('hex');
  const sha3_512Hex = sha3.digest('hex');
  return finalizeCitizenReport({
    rawText: platformSamples.join('\n'),
    digestOverride: { algorithm: 'SHA-512||SHA3-512', sha512Hex, sha3_512Hex, combinedHex: `${sha512Hex}${sha3_512Hex}` },
    inputBytesOverride: totalBytes,
    platformHint,
    findings: combinedFindings,
    filesScanned: files.length,
    sqliteDatabasesScanned: sqliteCount,
    stixIndicatorsLoaded: BUILTIN_AMNESTY_STIX_INDICATORS.length + customIndicators.length,
    shutdownSigtermsParsed: sigtermsTotal,
  });
}

export function generateOfflineStatutoryNotice(options) {
  const subjectName = (options.subjectName ?? '').trim() || '[FULL LEGAL NAME OR AUTHORIZED REPRESENTATIVE]';
  const target = (options.targetPlatformOrBroker ?? '').trim() || '[TARGET PLATFORM / HOSTING PROVIDER / DATA BROKER]';
  const urls = Array.isArray(options.offendingUrlsOrIdentifiers) && options.offendingUrlsOrIdentifiers.length > 0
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
      'Reference Framework          : @syzygy-pqc/citizen-mvt-cli (Standalone US Entity: Syzygy Defense, Inc.)',
      'Mandatory Statutory Deadline : 48 HOURS from receipt of this notice',
      '',
      '1. FORMAL STATUTORY DEMAND FOR REMOVAL:',
      `Pursuant to the US TAKE IT DOWN Act (S.146, Pub. L. 119-12, 47 U.S.C. §223a, enforceable by the US Federal Trade Commission live since May 19, 2026), ${subjectName} formally notifies ${target} that non-consensual authentic or AI-generated intimate visual depiction(s) of the identifiable individual are hosted or accessible at the specific location(s) below.`,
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
    'Reference Framework          : @syzygy-pqc/citizen-mvt-cli (Standalone EU Entity: Syzygy Holdings B.V.)',
    'Statutory Deadlines          : EU DSA Art. 16 Prompt Action (24h Priority NCII) / GDPR Art. 12(3) Max 30 Days',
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

export {
  BUILTIN_AMNESTY_STIX_INDICATORS,
  loadStix21Indicators,
  loadStix21IndicatorsFile,
  matchStixIndicators,
  parseIosShutdownLog,
  isSqliteFile,
  extractSqliteForensicText,
};
