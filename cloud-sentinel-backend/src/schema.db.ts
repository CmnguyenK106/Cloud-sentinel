import fs from "node:fs";
import path from "node:path";
import Database from "better-sqlite3";
import { z } from "zod";
import {
  IoCSchema,
  type IncidentRecord,
  type TriageEvaluation,
} from "./schema.js";

const SCHEMA_SQL = `
  CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    window_hash TEXT NOT NULL,
    threat_category TEXT NOT NULL,
    severity TEXT NOT NULL,
    summary TEXT NOT NULL,
    iocs_json TEXT NOT NULL,
    mitigation_json TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    raw_sanitized_logs TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_incidents_timestamp
    ON incidents(timestamp DESC);

  CREATE INDEX IF NOT EXISTS idx_incidents_severity
    ON incidents(severity);

  CREATE INDEX IF NOT EXISTS idx_incidents_window_hash
    ON incidents(window_hash);
`;

const IocListSchema = z.array(IoCSchema);
const StringListSchema = z.array(z.string());

interface IncidentRow {
  id: number;
  timestamp: string;
  window_hash: string;
  threat_category: string;
  severity: string;
  summary: string;
  iocs_json: string;
  mitigation_json: string;
  latency_ms: number;
  raw_sanitized_logs: string;
}

function prepareDatabaseDirectory(dbPath: string): void {
  if (dbPath === ":memory:" || dbPath.startsWith("file::memory:")) {
    return;
  }

  const directory = path.dirname(path.resolve(dbPath));
  fs.mkdirSync(directory, { recursive: true });
}

function mapRow(row: IncidentRow): IncidentRecord {
  return {
    id: row.id,
    timestamp: row.timestamp,
    window_hash: row.window_hash,
    threat_category: row.threat_category as IncidentRecord["threat_category"],
    severity: row.severity as IncidentRecord["severity"],
    summary: row.summary,
    iocs: IocListSchema.parse(JSON.parse(row.iocs_json)),
    recommended_mitigation: StringListSchema.parse(
      JSON.parse(row.mitigation_json),
    ),
    latency_ms: row.latency_ms,
    raw_sanitized_logs: row.raw_sanitized_logs,
  };
}

export type DatabaseConnection = Database.Database;

export interface IncidentRepository {
  insert(
    evalData: TriageEvaluation,
    rawLogs: string,
    latencyMs: number,
    windowHash: string,
    timestamp?: string,
  ): IncidentRecord;
  getRecent(limit?: number): IncidentRecord[];
  findByWindowHash(windowHash: string): IncidentRecord | null;
  count(): number;
  purgeOlderThan(days: number): number;
  close(): void;
}

export function openDatabase(dbPath: string): DatabaseConnection {
  prepareDatabaseDirectory(dbPath);

  const db = new Database(dbPath);
  db.pragma("journal_mode = WAL");
  db.pragma("busy_timeout = 5000");
  db.pragma("synchronous = NORMAL");
  db.pragma("foreign_keys = ON");
  db.exec(SCHEMA_SQL);

  return db;
}

export function createIncidentRepository(
  db: DatabaseConnection,
): IncidentRepository {
  const insertStatement = db.prepare(`
    INSERT INTO incidents (
      timestamp,
      window_hash,
      threat_category,
      severity,
      summary,
      iocs_json,
      mitigation_json,
      latency_ms,
      raw_sanitized_logs
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const recentStatement = db.prepare(`
    SELECT *
    FROM incidents
    ORDER BY id DESC
    LIMIT ?
  `);

  const hashStatement = db.prepare(`
    SELECT *
    FROM incidents
    WHERE window_hash = ?
    ORDER BY id DESC
    LIMIT 1
  `);

  const countStatement = db.prepare(`
    SELECT COUNT(*) AS total
    FROM incidents
  `);

  const purgeStatement = db.prepare(`
    DELETE FROM incidents
    WHERE timestamp < ?
  `);

  return {
    insert(
      evalData: TriageEvaluation,
      rawLogs: string,
      latencyMs: number,
      windowHash: string,
      timestamp: string = new Date().toISOString(),
    ): IncidentRecord {
      const info = insertStatement.run(
        timestamp,
        windowHash,
        evalData.threat_category,
        evalData.severity,
        evalData.summary,
        JSON.stringify(evalData.iocs),
        JSON.stringify(evalData.recommended_mitigation),
        latencyMs,
        rawLogs,
      );

      return {
        id: Number(info.lastInsertRowid),
        timestamp,
        window_hash: windowHash,
        latency_ms: latencyMs,
        raw_sanitized_logs: rawLogs,
        ...evalData,
      };
    },

    getRecent(limit: number = 25): IncidentRecord[] {
      const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 1_000);
      const rows = recentStatement.all(safeLimit) as IncidentRow[];
      return rows.map(mapRow);
    },

    findByWindowHash(windowHash: string): IncidentRecord | null {
      const row = hashStatement.get(windowHash) as IncidentRow | undefined;
      return row ? mapRow(row) : null;
    },

    count(): number {
      const row = countStatement.get() as { total: number };
      return row.total;
    },

    purgeOlderThan(days: number): number {
      const safeDays = Math.min(Math.max(Math.trunc(days), 1), 3_650);
      const cutoff = new Date(
        Date.now() - safeDays * 24 * 60 * 60 * 1_000,
      ).toISOString();
      const info = purgeStatement.run(cutoff);
      db.pragma("wal_checkpoint(TRUNCATE)");
      return info.changes;
    },

    close(): void {
      db.close();
    },
  };
}
