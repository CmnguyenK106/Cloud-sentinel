import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createLogStream } from "../src/logStream.js";

let directory: string;
let authPath: string;
let accessPath: string;

beforeEach(() => {
  directory = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-stream-"));
  authPath = path.join(directory, "auth.log");
  accessPath = path.join(directory, "access.log");
  fs.writeFileSync(authPath, "");
  fs.writeFileSync(accessPath, "");
});

afterEach(() => {
  fs.rmSync(directory, { recursive: true, force: true });
});

function createStream(overrides: {
  batchMaxLines?: number;
  batchMaxWaitMs?: number;
  analysisMinIntervalMs?: number;
  windowLines?: number;
} = {}) {
  return createLogStream({
    authLogPath: authPath,
    accessLogPath: accessPath,
    windowLines: overrides.windowLines ?? 50,
    liveLogLines: 100,
    startAt: "beginning",
    readIntervalMs: 1_000,
    batchMaxLines: overrides.batchMaxLines ?? 2,
    batchMaxWaitMs: overrides.batchMaxWaitMs ?? 100_000,
    analysisMinIntervalMs: overrides.analysisMinIntervalMs ?? 0,
  });
}

describe("createLogStream", () => {
  it("reads only new lines and returns a batch", async () => {
    fs.appendFileSync(
      authPath,
      "Failed password for root from 185.220.101.45\nInvalid user admin\n",
    );
    const stream = createStream();

    const batch = await stream.tick();

    expect(batch).not.toBeNull();
    expect(batch?.entries).toHaveLength(2);
    expect(batch?.window.combinedLogs).toContain(
      "Failed password for root from 185.220.101.45",
    );
    expect(batch?.window.combinedLogs).toContain("=== ACCESS_LOG ===");

    expect(await stream.tick()).toBeNull();
  });

  it("keeps a partial line until the next read", async () => {
    fs.appendFileSync(authPath, "line one\npart");
    const stream = createStream({ batchMaxLines: 10 });

    await stream.tick();
    expect(stream.getRecent()).toHaveLength(1);
    expect(stream.getRecent()[0]?.line).toBe("line one");

    fs.appendFileSync(authPath, "ial\n");
    await stream.tick();

    expect(stream.getRecent().map((entry) => entry.line)).toEqual([
      "line one",
      "partial",
    ]);
  });

  it("sanitizes live log lines", async () => {
    fs.appendFileSync(
      accessPath,
      '203.0.113.9 - - "GET /.env?api_key=sk_live_123 HTTP/1.1" 404\n',
    );
    const stream = createStream({ batchMaxLines: 10 });

    await stream.tick();
    const line = stream.getRecent()[0]?.line ?? "";

    expect(line).not.toContain("sk_live_123");
    expect(line).toContain("api_key=[REDACTED]");
  });

  it("waits for the analysis interval", async () => {
    fs.appendFileSync(authPath, "first\nsecond\n");
    const stream = createStream({
      batchMaxLines: 1,
      analysisMinIntervalMs: 60_000,
    });

    const first = await stream.tick();
    expect(first).not.toBeNull();

    fs.appendFileSync(authPath, "third\n");
    expect(await stream.tick()).toBeNull();
    expect(stream.getStatus().pending_lines).toBe(1);
  });

  it("reads the new file after rotation", async () => {
    fs.writeFileSync(authPath, "old\n");
    const stream = createStream({ batchMaxLines: 10 });

    await stream.tick();
    fs.renameSync(authPath, `${authPath}.1`);
    fs.writeFileSync(authPath, "new\n");
    await stream.tick();

    expect(stream.getRecent().map((entry) => entry.line)).toEqual([
      "old",
      "new",
    ]);
  });

  it("exposes recent lines and agent status", async () => {
    fs.appendFileSync(authPath, "one\ntwo\n");
    const stream = createStream({ batchMaxLines: 2 });

    await stream.tick();

    const status = stream.getStatus();
    expect(status.pending_lines).toBe(0);
    expect(status.last_batch_size).toBe(2);
    expect(status.total_lines_read).toBe(2);
    expect(stream.getRecent(1)).toHaveLength(1);
  });

  it("requeues a failed batch", async () => {
    fs.appendFileSync(authPath, "one\ntwo\n");
    const stream = createStream({ batchMaxLines: 2 });
    const batch = await stream.tick();

    expect(batch).not.toBeNull();
    stream.requeue(batch as NonNullable<typeof batch>);

    expect(stream.getStatus().pending_lines).toBe(2);
  });
});
