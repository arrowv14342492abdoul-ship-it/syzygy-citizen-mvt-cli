# `@syzygy-pqc/citizen-mvt-cli`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fcitizen-mvt-cli?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/citizen-mvt-cli)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Zero Telemetry](https://img.shields.io/badge/Telemetry-0%25%20Offline-10b981.svg)](./SECURITY.md)
<!-- SYZYGY_W87_BADGES_END -->

**Free Open-Core Zero-Telemetry Local Citizen Mobile Forensic & Stalkerware CLI Verifier (`v1.1.0` · €0 Forever · Apache-2.0 · Zero Runtime Dependencies)**

Operated under a **100% Lawful Victim-Consented Defensive Charter** by:
- **Standalone EU Entity:** `Syzygy Holdings B.V.` (Netherlands · EU GDPR Art. 17 / EU DSA Art. 16 & 22 / EU eIDAS 2.0)
- **Standalone US Entity:** `Syzygy Defense, Inc.` (United States · US TAKE IT DOWN Act S.146 / `47 U.S.C. § 223a` live May 19, 2026 / US FRE 902(14))

## Real Offline Forensic Capabilities (`v1.1.0`, True `deps=0`)

1. **100% Offline & Zero Telemetry:** Zero outbound network calls, zero cloud uploads, and **0 external runtime npm dependencies** — strictly Node.js 22+ built-ins (`node:fs`, `node:path`, `node:crypto`, `node:sqlite`).
2. **Recursive Backup & SQLite Forensic Scanning:**
   - **Extracted Directories & Single Files:** Recursively scans extracted iOS backups, `sysdiagnose_*` folders, or `AndroidQF` exports cleanly (zero `EISDIR` crashes) with per-file provenance (`sourceFile`).
   - **Node 22 Built-In `node:sqlite` Reader:** Opens real binary SQLite databases (`DataUsage.sqlite`, `sms.db`, `Manifest.db`, `netusage.sqlite`) strictly **read-only** to inspect process/SMS/file tables.
   - **Real iOS `Shutdown.log` Parser:** Parses actual `SIGTERM: <epoch>` and `Client: <path>` lines to detect backwards timestamp regressions and suspicious `/private/var/tmp/` or `/exec/bh` lingering clients.
   - **Amnesty MVT STIX 2.1 Loader (`--iocs <file.stix2>`):** Loads official STIX 2.1 JSON indicator bundles offline alongside verified built-in Amnesty Tech / Citizen Lab indicators (including `app-analytics-services.com`).
3. **Low-False-Positive Behavioral Correlation:**
   - Per-package Android `dumpsys` / `AndroidQF` correlation explicitly excludes stock system & MDM packages (`com.google.android.marvin.talkback`, `com.google.android.apps.adm`, Intune/Jamf).
   - Corporate VPN/MDM/dev proxy CA certificates are classified as `INFO_CORPORATE_CA` — never triggering domestic-abuse alerts.
   - Tightened Operation Triangulation & Coruna rules eliminate benign `BackupAgent` and city-name false positives.
4. **Mandatory `SILENT-SHELTER` Survivor Safety Guard (Zero Victim Upsell):**
   - Whenever stalkerware is detected, the CLI **NEVER** instructs or executes automatic uninstallation (`silentShelterHold: true`, `autoDeleteBlocked: true`), **NEVER** displays commercial upsells or pricing banners to a survivor in crisis (`suppressCommercialUpsell: true`), and provides 24/7 confidential domestic-violence helplines + local `SHA-512 || SHA3-512` evidence hashes.
5. **OASIS SARIF 2.1.0, CycloneDX 1.6 CBOM, GitHub Action (`action.yml`) & Offline Statutory Notice Templates (`US 47 U.S.C. § 223a` / `EU GDPR Art. 17 + DSA Art. 16`).**

## Installation & Usage (`yarn` / `node` Only)

```bash
yarn add @syzygy-pqc/citizen-mvt-cli

# Scan a single export, Shutdown.log, binary SQLite DB, or full extracted backup directory
yarn syzygy-citizen-mvt scan ./my-sysdiagnose-dir --iocs ./amnesty-pegasus.stix2
yarn syzygy-citizen-mvt scan ./DataUsage.sqlite --platform=ios --sarif out.sarif --cbom out.cdx.json

# Output machine-readable JSON
yarn syzygy-citizen-mvt scan ./Shutdown.log --json

# Generate offline statutory removal notices (--flag=value or --flag value)
yarn syzygy-citizen-mvt notice --jurisdiction=us --name "Jane Doe" --platform "ExampleHost"
yarn syzygy-citizen-mvt notice --jurisdiction=eu --name "Jane Doe" --platform "ExampleBroker"

# Run built-in offline verification self-test & Node 22 test suite
yarn syzygy-citizen-mvt selftest
node --test test/verifier.test.mjs
```

### Exit Codes
- `0`: Clean (no actionable spyware/stalkerware indicators detected; `INFO_CORPORATE_CA` notes do not fail exit code).
- `2`: Actionable spyware, stalkerware (`SILENT-SHELTER` hold), or anti-forensic tamper indicators detected.
- `1`: Malformed CLI arguments, missing path, or invalid STIX 2.1 JSON.

---

## Citizen Safety & Institutional Licensing

- **Citizens, Journalists & Domestic-Violence Shelters:** **€0 Forever (Apache-2.0)** — no registration, no telemetry, and zero commercial upsell banners during safety scans.
- **Enterprise / Institutional Fleet Support (`SYZ-SENTINEL-360`):** Organizations seeking managed multi-fleet attestation may optionally pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) in CI pipelines or visit [https://syzygy-pqc.eu/?dealroom=commercial&pkg=citizen-mvt-cli](https://syzygy-pqc.eu/?dealroom=commercial&pkg=citizen-mvt-cli) · `security@syzygy-pqc.eu`.
