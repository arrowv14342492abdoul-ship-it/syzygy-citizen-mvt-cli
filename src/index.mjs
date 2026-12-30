/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/citizen-mvt-cli — Programmatic Zero-Dependency Node 22 ESM Entrypoint
 * 100% Offline Zero-Telemetry Citizen Mobile Forensic & Stalkerware Verifier.
 */

export * from './verifier.mjs';
export {
  resolveSyzygyLicense,
  verifySyzygyLicenseOffline,
  formatCiAttestationBadge,
  emitProUpgradeCta,
} from '../bin/_syzygyLicenseClient.mjs';
