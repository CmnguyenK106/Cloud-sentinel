import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { LogWindow } from "../src/collector.js";
import { silentLogger } from "../src/logger.js";
import type { LlmClient } from "../src/llmClient.js";
import type { IncidentRecord, TriageEvaluation } from "../src/schema.js";
import {
  createIncidentRepository,
  openDatabase,
  type DatabaseConnection,
  type IncidentRepository,
} from "../src/schema.db.js";
import { createTriageService } from "../src/triage.js";
import type { HostTelemetry } from "../src/telemetry.js";

const telemetry: HostTelemetry = {
  environment: "test",
  cpu_load_1m: 0.1,
  ram_usage_percent: 20,
  uptime_hours: 1,
  oci_instance_id: "local",
  oci_shape: "local",
  oci_ad: "local",
};

const evaluation: TriageEvaluation = {
  threat_category: "BRUTE_FORCE",
  severity: "HIGH",
  summary: "Repeated failed SSH logins.",
  iocs: [
    {
      source_ip: "185.220.101.45",
      target_account: "root",
      queried_path: "/",
    },
  ],
  recommended_mitigation: ["Disable SSH password authentication."],
};

const window: LogWindow = {
  authLines: ["failed login"],
  accessLines: [],
  combinedLogs: "=== AUTH_LOG ===\nfailed login\n=== ACCESS_LOG ===\n(empty)",
  windowHash: "hash-1",
};

let directory: string;
let database: DatabaseConnection;
let repository: IncidentRepository;

beforeEach(() => {
  directory = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-triage-"));
  database = openDatabase(path.join(directory, "sentinel.db"));
  repository = createIncidentRepository(database);
});

afterEach(() => {
  repository.close();
  fs.rmSync(directory, { recursive: true, force: true });
});

function createService(
  llm: LlmClient,
  overrides: {
    onIncident?: (record: ReturnType<IncidentRepository["insert"]>) => void;
    notifyWebhook?: (record: ReturnType<IncidentRepository["insert"]>) => Promise<void>;
    getLogWindow?: () => Promise<LogWindow>;
  } = {},
) {
  return createTriageService({
    config: {
      AUTH_LOG_PATH: "auth.log",
      ACCESS_LOG_PATH: "access.log",
      SLIDING_WINDOW_LINES: 25,
      TAIL_BYTES: 16_384,
    },
    repository,
    llm,
    getTelemetry: async () => telemetry,
    logger: silentLogger,
    getLogWindow: overrides.getLogWindow ?? (async () => window),
    onIncident: overrides.onIncident,
    notifyWebhook: overrides.notifyWebhook,
  });
}

describe("createTriageService", () => {
  it("creates and stores a new incident", async () => {
    const llm = { evaluate: vi.fn(async () => evaluation) };
    const onIncident = vi.fn();
    const service = createService(llm, { onIncident });

    const result = await service.run(false);

    expect(result.created).toBe(true);
    expect(result.deduplicated).toBe(false);
    expect(result.record.severity).toBe("HIGH");
    expect(result.record.window_hash).toBe("hash-1");
    expect(llm.evaluate).toHaveBeenCalledOnce();
    expect(onIncident).toHaveBeenCalledOnce();
    expect(repository.count()).toBe(1);
  });

  it("skips a duplicate window", async () => {
    const llm = { evaluate: vi.fn(async () => evaluation) };
    const service = createService(llm);

    const first = await service.run(false);
    const second = await service.run(false);

    expect(first.created).toBe(true);
    expect(second.created).toBe(false);
    expect(second.deduplicated).toBe(true);
    expect(second.record.id).toBe(first.record.id);
    expect(llm.evaluate).toHaveBeenCalledOnce();
  });

  it("forces a new evaluation", async () => {
    const llm = { evaluate: vi.fn(async () => evaluation) };
    const service = createService(llm);

    await service.run(false);
    const forced = await service.run(true);

    expect(forced.created).toBe(true);
    expect(llm.evaluate).toHaveBeenCalledTimes(2);
    expect(repository.count()).toBe(2);
  });

  it("coalesces concurrent calls into one evaluation", async () => {
    let release = (): void => undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const llm = {
      evaluate: vi.fn(async () => {
        await gate;
        return evaluation;
      }),
    };
    const service = createService(llm);

    const first = service.run(false);
    const second = service.run(false);
    release();

    const results = await Promise.all([first, second]);

    expect(llm.evaluate).toHaveBeenCalledOnce();
    expect(results.filter((result) => result.created)).toHaveLength(1);
    expect(results.filter((result) => result.deduplicated)).toHaveLength(1);
  });

  it("sends a webhook after storing an incident", async () => {
    const llm = { evaluate: vi.fn(async () => evaluation) };
    const notifyWebhook = vi.fn(
      async (_record: IncidentRecord) => undefined,
    );
    const service = createService(llm, { notifyWebhook });

    await service.run(false);
    await new Promise((resolve) => setTimeout(resolve, 0));

    expect(notifyWebhook).toHaveBeenCalledOnce();
    expect(notifyWebhook.mock.calls[0]?.[0]?.severity).toBe("HIGH");
  });

  it("clears the in-flight promise after an error", async () => {
    const llm = {
      evaluate: vi
        .fn()
        .mockRejectedValueOnce(new Error("llm down"))
        .mockResolvedValueOnce(evaluation),
    };
    const service = createService(llm);

    await expect(service.run(false)).rejects.toThrow("llm down");
    const result = await service.run(false);

    expect(result.created).toBe(true);
    expect(repository.count()).toBe(1);
  });
});
