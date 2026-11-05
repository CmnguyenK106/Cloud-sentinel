import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  createIncidentRepository,
  openDatabase,
  type DatabaseConnection,
  type IncidentRepository,
} from "../src/schema.db.js";
import type { TriageEvaluation } from "../src/schema.js";

const evaluation: TriageEvaluation = {
  threat_category: "PROBE_SCAN",
  severity: "MEDIUM",
  summary: "Sensitive paths were requested.",
  iocs: [
    {
      source_ip: "203.0.113.10",
      target_account: "none",
      queried_path: "/.env",
    },
  ],
  recommended_mitigation: ["Block the source address."],
};

let directory: string;
let db: DatabaseConnection;
let repo: IncidentRepository;

beforeEach(() => {
  directory = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-db-"));
  db = openDatabase(path.join(directory, "nested", "sentinel.db"));
  repo = createIncidentRepository(db);
});

afterEach(() => {
  repo.close();
  fs.rmSync(directory, { recursive: true, force: true });
});

describe("IncidentRepository", () => {
  it("inserts and reads an incident", () => {
    const record = repo.insert(
      evaluation,
      "sanitized logs",
      42,
      "hash-1",
      "2026-10-23T10:00:00.000Z",
    );

    expect(record.id).toBe(1);
    expect(record.window_hash).toBe("hash-1");
    expect(record.summary).toBe(evaluation.summary);

    const recent = repo.getRecent();
    expect(recent).toHaveLength(1);
    expect(recent[0]).toEqual(record);
  });

  it("returns the newest incident first", () => {
    repo.insert(evaluation, "first", 10, "hash-1", "2026-10-23T10:00:00.000Z");
    repo.insert(evaluation, "second", 20, "hash-2", "2026-10-23T11:00:00.000Z");

    const recent = repo.getRecent(2);

    expect(recent.map((item) => item.raw_sanitized_logs)).toEqual([
      "second",
      "first",
    ]);
  });

  it("finds an incident by window hash", () => {
    repo.insert(evaluation, "logs", 12, "unique-hash");

    expect(repo.findByWindowHash("unique-hash")?.raw_sanitized_logs).toBe(
      "logs",
    );
    expect(repo.findByWindowHash("missing-hash")).toBeNull();
  });

  it("counts stored incidents", () => {
    expect(repo.count()).toBe(0);

    repo.insert(evaluation, "logs", 12, "hash-1");
    repo.insert(evaluation, "logs", 12, "hash-2");

    expect(repo.count()).toBe(2);
  });

  it("purges incidents older than the retention window", () => {
    repo.insert(evaluation, "old", 12, "old-hash", "2000-01-01T00:00:00.000Z");
    repo.insert(evaluation, "new", 12, "new-hash", new Date().toISOString());

    const removed = repo.purgeOlderThan(30);

    expect(removed).toBe(1);
    expect(repo.count()).toBe(1);
    expect(repo.getRecent()[0]?.raw_sanitized_logs).toBe("new");
  });

  it("clamps the recent limit", () => {
    repo.insert(evaluation, "one", 12, "hash-1");
    repo.insert(evaluation, "two", 12, "hash-2");

    expect(repo.getRecent(0)).toHaveLength(1);
    expect(repo.getRecent(10_000)).toHaveLength(2);
  });
});
