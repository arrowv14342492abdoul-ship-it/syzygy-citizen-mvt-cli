# `@syzygy-pqc/citizen-mvt-cli`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fcitizen-mvt-cli?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/citizen-mvt-cli)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=citizen-mvt-cli&cliff=cnsa2-cra-nis2-jan1&sku=syzygy-sentinel-uhnw)
<!-- SYZYGY_W87_BADGES_END -->

**Free Open-Core Zero-Telemetry Local Citizen MVT & Stalkerware CLI Verifier (Tier 0 · €0 · Apache-2.0)**

Operated under a **100% Lawful Victim-Consented Defensive Charter** by:
- **Standalone EU Entity:** `Syzygy Holdings B.V.` (Netherlands · EU GDPR Art. 17 / EU DSA Art. 16 & 22 / EU eIDAS 2.0)
- **Standalone US Entity:** `Syzygy Defense, Inc.` (United States · US TAKE IT DOWN Act S.146 live May 19, 2026 / US FRE 902(14))

## Privacy & Safety Guarantees
1. **100% Offline & Zero Telemetry:** Zero outbound network calls, zero cloud uploads, zero external npm runtime dependencies. Every analysis runs purely on local files using Node built-in modules (`node:fs`, `node:path`, `node:crypto`).
2. **Dual-OS 2025–2026 Threat Coverage:**
   - **iOS (`sysdiagnose`, `Shutdown.log`, `DataUsage.sqlite` JSON, `sms.db`/`BlastDoor`, `lockdownd`, `CrashReporter`):** Detects `Paragon Graphite / BIGPRETZEL`, `DarkSword iOS 18/26 Data-Only Chain`, `Coruna`, `CVE-2025-55177 WhatsApp Zero-Click`, `iOS 26 Shutdown.log Overwrite`, `NSO Pegasus`, `Operation Triangulation`, and `Intellexa Predator`.
   - **Android (`AndroidQF` JSON, `dumpsys`, `pm list packages`, User-CA certs):** Detects `NoviSpy Android` and **36 cataloged Android stalkerware families (33+)** plus behavioral AccessibilityService / DeviceAdmin / NotificationListener / User-CA MITM / Hidden-Launcher heuristics.
3. **Mandatory `SILENT-SHELTER` Safety Guard:** Whenever stalkerware is detected, the CLI **NEVER** instructs or executes automatic uninstallation (`silentShelterHold: true`, `autoDeleteBlocked: true`). Deleting stalkerware immediately can alert an abusive partner and escalate physical risk. Instead, it displays a trauma-informed safety banner, 24/7 confidential helplines, and local `SHA-512 || SHA3-512` evidence hashes for `FRE 902(14)` / `EU eIDAS 2.0`.
4. **Offline Statutory Notice Templates:** Generates ready-to-file templates for:
   - **US TAKE IT DOWN Act (`S.146`, Pub. L. 119-12 — FTC Sec. 3 48-Hr Enforcement Live May 19, 2026)**
   - **EU GDPR Art. 17 & EU Digital Services Act (DSA) Art. 16**

## Usage

```bash
# Scan a local iOS sysdiagnose / Shutdown.log or AndroidQF / dumpsys export
yarn tsx packages/syzygy-citizen-mvt-cli/src/cli.ts scan ./my-export.json

# Output machine-readable JSON
yarn tsx packages/syzygy-citizen-mvt-cli/src/cli.ts scan ./shutdown.log --json

# Generate offline statutory notice templates
yarn tsx packages/syzygy-citizen-mvt-cli/src/cli.ts notice --jurisdiction us --name "Jane Doe" --platform "ExampleHost"
yarn tsx packages/syzygy-citizen-mvt-cli/src/cli.ts notice --jurisdiction eu --name "Jane Doe" --platform "ExampleBroker"

# Run built-in offline verification self-test
yarn tsx packages/syzygy-citizen-mvt-cli/src/cli.ts self-test
```

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions, SARIF / CycloneDX CBOM | **€0 Forever** | `yarn add @syzygy-pqc/citizen-mvt-cli` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €0 Citizens / Pro Fleet** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=citizen-mvt-cli&cliff=cnsa2-cra-nis2-jan1&sku=syzygy-sentinel-uhnw) |
| **Enterprise Suite (`SYZ-SENTINEL-360 Executive`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=citizen-mvt-cli&cliff=cnsa2-cra-nis2-jan1&sku=syzygy-sentinel-uhnw) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/dual-pqc-sign`) | **Micro-metered** | [`dual-pqc-sign`](https://syzygy-pqc.eu/api/x402/invoke/dual-pqc-sign) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
