/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/citizen-mvt-cli v1.1.0 — Zero-Dependency Node 22 Built-In `node:sqlite` Forensic Reader
 * Safely inspects real iOS/Android SQLite artifacts (`DataUsage.sqlite`, `sms.db`, `Manifest.db`,
 * `netusage.sqlite`) in strict read-only mode with zero external dependencies.
 */

import fs from 'node:fs';
import { createRequire } from 'node:module';

const SQLITE_MAGIC = Buffer.from('SQLite format 3\0', 'ascii');
const PRIORITY_FORENSIC_TABLES = [
  'ZPROCESS',
  'ZLIVEUSAGE',
  'Files',
  'message',
  'handle',
  'attachment',
  'ZATTACHMENT',
  'ZSFASSET',
  'accounts',
  'packages',
];
const MAX_ROWS_PER_TABLE = 2500;
const MAX_TOTAL_EXTRACTED_CHARS = 2 * 1024 * 1024; // 2 MB cap per DB

/** Checks whether a file begins with the 16-byte `SQLite format 3\0` magic header. */
export function isSqliteFile(filePath) {
  let fd;
  try {
    fd = fs.openSync(filePath, 'r');
    const header = Buffer.alloc(16);
    const bytesRead = fs.readSync(fd, header, 0, 16, 0);
    return bytesRead === 16 && header.equals(SQLITE_MAGIC);
  } catch {
    return false;
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch { /* ignore */ }
    }
  }
}

let cachedDatabaseSync = undefined;
function getNodeSqliteDatabaseSync() {
  if (cachedDatabaseSync !== undefined) return cachedDatabaseSync;
  try {
    const req = createRequire(import.meta.url);
    const mod = req('node:sqlite');
    cachedDatabaseSync = typeof mod?.DatabaseSync === 'function' ? mod.DatabaseSync : null;
  } catch {
    cachedDatabaseSync = null;
  }
  return cachedDatabaseSync;
}

/**
 * Opens a binary SQLite database strictly read-only via Node 22 built-in `node:sqlite`
 * and extracts text values from iOS/Android forensic tables for STIX 2.1 & rule analysis.
 */
export function extractSqliteForensicText(filePath) {
  const DatabaseSync = getNodeSqliteDatabaseSync();
  if (!DatabaseSync) {
    return {
      sqliteOpened: false,
      tablesScanned: [],
      rowsScanned: 0,
      extractedText: '',
      warning: 'NODE_SQLITE_UNAVAILABLE',
    };
  }

  let db;
  const tablesScanned = [];
  let rowsScanned = 0;
  const chunks = [];
  let totalChars = 0;

  try {
    db = new DatabaseSync(filePath, { readOnly: true });
    const tableRows = db
      .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
      .all();
    const allNames = tableRows.map((r) => String(r.name || '')).filter(Boolean);

    // Prioritize known iOS/Android MVT forensic tables first, then remaining user tables
    const ordered = [
      ...allNames.filter((t) => PRIORITY_FORENSIC_TABLES.some((p) => p.toLowerCase() === t.toLowerCase())),
      ...allNames.filter((t) => !PRIORITY_FORENSIC_TABLES.some((p) => p.toLowerCase() === t.toLowerCase())),
    ];

    for (const tableName of ordered) {
      if (totalChars >= MAX_TOTAL_EXTRACTED_CHARS) break;
      const safeIdent = `"${tableName.replace(/"/g, '""')}"`;
      try {
        const rows = db.prepare(`SELECT * FROM ${safeIdent} LIMIT ${MAX_ROWS_PER_TABLE}`).all();
        tablesScanned.push(tableName);
        for (const row of rows) {
          rowsScanned += 1;
          const values = [];
          for (const [col, val] of Object.entries(row)) {
            if (typeof val === 'string' && val.length > 0 && val.length <= 4096) {
              values.push(`${col}=${val}`);
            }
          }
          if (values.length > 0) {
            const line = `[${tableName}] ${values.join(' | ')}`;
            chunks.push(line);
            totalChars += line.length;
            if (totalChars >= MAX_TOTAL_EXTRACTED_CHARS) break;
          }
        }
      } catch {
        // Skip unreadable virtual/FTS tables gracefully
      }
    }

    return {
      sqliteOpened: true,
      tablesScanned,
      rowsScanned,
      extractedText: chunks.join('\n'),
      warning: null,
    };
  } catch (err) {
    return {
      sqliteOpened: false,
      tablesScanned,
      rowsScanned,
      extractedText: '',
      warning: `SQLITE_READ_ERROR:${err instanceof Error ? err.message : String(err)}`,
    };
  } finally {
    if (db) {
      try { db.close(); } catch { /* ignore */ }
    }
  }
}
