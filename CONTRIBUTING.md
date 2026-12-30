# Contributing to `@syzygy-pqc/citizen-mvt-cli`

1. **True Zero Runtime Dependencies (`"dependencies": {}`):** All forensic parsers (including SQLite via Node 22 built-in `node:sqlite`) MUST use Node.js built-ins only.
2. **Zero Telemetry & Survivor-First Ethics:** NEVER add outbound network calls, analytics, auto-delete stalkerware logic, or commercial upsells on `SILENT-SHELTER` crisis alerts.
3. **Supply-Chain Policy (`yarn` / `node` Only):** Never use bare `npx` in scripts, workflows, or documentation.
4. **Testing:** Run `node --test test/verifier.test.mjs` and `node bin/syzygy-citizen-mvt.mjs selftest` before opening a PR.
