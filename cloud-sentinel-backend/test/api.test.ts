import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createApp } from "../src/app.js";
import { loadConfig } from "../src/config.js";
import { EventBus } from "../src/events.js";
import { silentLogger } from "../src/logger.js";
import type { LogNodeClient } from "../src/logNodeClient.js";
import type { LogStreamService } from "../src/logStream.js";
import type { IncidentRecord, TriageEvaluation } from "../src/schema.js";
import {
  createIncidentRepository,
  openDatabase,
  type DatabaseConnection,
  type IncidentRepository,
} from "../src/schema.db.js";
import type { HostTelemetry } from "../src/telemetry.js";
import type { TriageService } from "../src/triage.js";

const TOKEN = "0123456789abcdef";

const telemetry: HostTelemetry = {
  environment: "test",
  cpu_load_1m: 0.1,
  ram_usage_percent: 20,
  uptime_hours: 1,
  oci_instance_id: "local",
  oci_shape: "local",
  oci_ad: "local",
};

const highEvaluation: TriageEvaluation = {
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

const lowEvaluation: TriageEvaluation = {
  threat_category: "BENIGN",
  severity: "LOW",
  summary: "Routine health check.",
  iocs: [
    {
      source_ip: "127.0.0.1",
      target_account: "none",
      queried_path: "/health",
    },
  ],
  recommended_mitigation: [],
};

let directory: string;
let database: DatabaseConnection;
let repository: IncidentRepository;
let events: EventBus<IncidentRecord>;
let triage: TriageService;
let logNode: LogNodeClient;
let logStream: LogStreamService;
let app: ReturnType<typeof createApp>;

function createTestApp(): ReturnType<typeof createApp> {
  const config = loadConfig({
    NODE_ENV: "test",
    API_AUTH_TOKEN: TOKEN,
    LLM_MODE: "mock",
    LLM_BASE_URL: "http://127.0.0.1:8000",
  });

  let sequence = 0;
  const fakeTriage: TriageService = {
    run: vi.fn(async () => {
      sequence += 1;
      const record = repository.insert(
        highEvaluation,
        "logs",
        10,
        `trigger-hash-${sequence}`,
      );
      events.publish(record);
      return { record, deduplicated: false, created: true };
    }),
  };
  triage = fakeTriage;

  logNode = {
    status: vi.fn(async () => ({
      reachable: true,
      paused: false,
      scenario: "mixed" as const,
      lines_per_second: 3,
      lines_written: 120,
    })),
    setScenario: vi.fn(async () => undefined),
    setRate: vi.fn(async () => undefined),
    pause: vi.fn(async () => undefined),
    resume: vi.fn(async () => undefined),
  };

  logStream = {
    tick: vi.fn(async () => null),
    getStatus: vi.fn(() => ({
      watching: true,
      auth_log_path: "auth.log",
      access_log_path: "access.log",
      last_read_at: "2026-10-25T08:00:00.000Z",
      last_line_at: "2026-10-25T08:00:00.000Z",
      total_lines_read: 120,
      pending_lines: 4,
      recent_lines: 120,
      last_batch_at: "2026-10-25T07:59:00.000Z",
      last_batch_size: 2,
      next_analysis_in_ms: 10_000,
      read_interval_ms: 1_000,
      batch_max_lines: 40,
      batch_max_wait_ms: 10_000,
      analysis_min_interval_ms: 30_000,
    })),
    getRecent: vi.fn(() => [
      {
        seq: 1,
        source: "auth" as const,
        line: "Failed password for root",
        received_at: "2026-10-25T08:00:00.000Z",
      },
    ]),
    requeue: vi.fn(),
    subscribe: vi.fn(() => () => undefined),
  };

  return createApp({
    config,
    repository,
    triage: fakeTriage,
    getTelemetry: async () => telemetry,
    logger: silentLogger,
    events,
    getLlmStatus: async () => ({
      reachable: true,
      base_url_host: "unit.trycloudflare.com",
      model: "drawais/Qwen3.5-9B-AWQ-INT4",
      latency_ms: 12,
      checked_at: "2026-10-25T08:00:00.000Z",
    }),
    logNode,
    logStream,
    startedAt: Date.now() - 1_000,
  });
}

beforeEach(() => {
  directory = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-api-"));
  database = openDatabase(path.join(directory, "sentinel.db"));
  repository = createIncidentRepository(database);
  events = new EventBus<IncidentRecord>();
  app = createTestApp();
});

afterEach(() => {
  repository.close();
  fs.rmSync(directory, { recursive: true, force: true });
});

const authHeaders = { authorization: `Bearer ${TOKEN}` };

describe("health routes", () => {
  it("serves health without auth", async () => {
    const response = await app.request("/healthz");

    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      status: string;
      service: string;
    };
    expect(body.status).toBe("ok");
    expect(body.service).toBe("cloud-sentinel");
  });

  it("serves readiness without auth", async () => {
    const response = await app.request("/readyz");

    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      database: boolean;
      auth_required: boolean;
    };
    expect(body.database).toBe(true);
    expect(body.auth_required).toBe(true);
  });
});

describe("static dashboard", () => {
  it("serves the dashboard HTML", async () => {
    const response = await app.request("/");

    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("text/html");
    expect(await response.text()).toContain("Cloud Sentinel");
  });

  it("serves the dashboard assets", async () => {
    const script = await app.request("/app.js");
    const style = await app.request("/style.css");

    expect(script.status).toBe(200);
    expect(script.headers.get("content-type")).toContain("javascript");
    expect(style.status).toBe(200);
    expect(style.headers.get("content-type")).toContain("text/css");
  });

  it("returns JSON 404 for a missing asset", async () => {
    const response = await app.request("/missing-asset.js");

    expect(response.status).toBe(404);
    expect(await response.json()).toEqual({ error: "not_found" });
  });
});

describe("llm status", () => {
  it("requires auth", async () => {
    const response = await app.request("/api/llm/status");

    expect(response.status).toBe(401);
  });

  it("returns the configured LLM status", async () => {
    const response = await app.request("/api/llm/status", {
      headers: authHeaders,
    });

    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      reachable: boolean;
      base_url_host: string;
      model: string;
      provider: string;
      thinking: string;
      api_key_configured: boolean;
    };
    expect(body.reachable).toBe(true);
    expect(body.base_url_host).toBe("unit.trycloudflare.com");
    expect(body.model).toBe("drawais/Qwen3.5-9B-AWQ-INT4");
    expect(body.provider).toBe("Mock LLM");
    expect(body.thinking).toBe("default");
    expect(body.api_key_configured).toBe(false);
  });
});

describe("log status and control", () => {
  it("returns agent and node status", async () => {
    const response = await app.request("/api/logs/status", {
      headers: authHeaders,
    });

    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      agent: { pending_lines: number };
      node: { reachable: boolean; scenario: string };
    };
    expect(body.agent.pending_lines).toBe(4);
    expect(body.node.reachable).toBe(true);
    expect(body.node.scenario).toBe("mixed");
  });

  it("returns recent sanitized lines", async () => {
    const response = await app.request("/api/logs/recent?limit=10", {
      headers: authHeaders,
    });

    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      lines: Array<{ line: string }>;
    };
    expect(body.lines).toHaveLength(1);
    expect(body.lines[0]?.line).toContain("Failed password");
  });

  it("changes the node scenario", async () => {
    const response = await app.request("/api/logs/scenario", {
      method: "POST",
      headers: {
        ...authHeaders,
        "content-type": "application/json",
      },
      body: JSON.stringify({ scenario: "probe_scan" }),
    });

    expect(response.status).toBe(200);
    expect(logNode.setScenario).toHaveBeenCalledWith("probe_scan");
  });

  it("rejects an invalid scenario", async () => {
    const response = await app.request("/api/logs/scenario", {
      method: "POST",
      headers: {
        ...authHeaders,
        "content-type": "application/json",
      },
      body: JSON.stringify({ scenario: "unknown" }),
    });

    expect(response.status).toBe(400);
  });

  it("pauses and resumes the node", async () => {
    const paused = await app.request("/api/logs/pause", {
      method: "POST",
      headers: authHeaders,
    });
    const resumed = await app.request("/api/logs/resume", {
      method: "POST",
      headers: authHeaders,
    });

    expect(paused.status).toBe(200);
    expect(resumed.status).toBe(200);
    expect(logNode.pause).toHaveBeenCalledOnce();
    expect(logNode.resume).toHaveBeenCalledOnce();
  });

  it("requires auth", async () => {
    const response = await app.request("/api/logs/status");

    expect(response.status).toBe(401);
  });
});

describe("session auth", () => {
  it("rejects a bad token", async () => {
    const response = await app.request("/api/session", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token: "wrong-token" }),
    });

    expect(response.status).toBe(401);
  });

  it("sets a session cookie for a valid token", async () => {
    const response = await app.request("/api/session", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token: TOKEN }),
    });

    expect(response.status).toBe(200);
    const cookie = response.headers.get("set-cookie");
    expect(cookie).toContain("sentinel_session=");
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("SameSite=Strict");
  });
});

describe("dashboard", () => {
  it("rejects a request without auth", async () => {
    const response = await app.request("/api/dashboard");

    expect(response.status).toBe(401);
  });

  it("returns telemetry, incidents, and forensics", async () => {
    repository.insert(highEvaluation, "logs", 10, "hash-high");
    repository.insert(lowEvaluation, "logs", 10, "hash-low");

    const response = await app.request("/api/dashboard", {
      headers: authHeaders,
    });

    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      telemetry: HostTelemetry;
      incidents: IncidentRecord[];
      forensics: Array<{ source_ip: string }>;
      auth_required: boolean;
    };

    expect(body.telemetry.environment).toBe("test");
    expect(body.incidents).toHaveLength(2);
    expect(body.forensics.length).toBeGreaterThan(0);
    expect(body.auth_required).toBe(true);
  });

  it("accepts a session cookie", async () => {
    const login = await app.request("/api/session", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token: TOKEN }),
    });
    const cookie = login.headers.get("set-cookie")?.split(";")[0];
    expect(cookie).toBeDefined();

    const response = await app.request("/api/dashboard", {
      headers: { cookie: cookie ?? "" },
    });

    expect(response.status).toBe(200);
  });
});

describe("incidents", () => {
  it("filters by severity and search text", async () => {
    repository.insert(highEvaluation, "logs", 10, "hash-high");
    repository.insert(lowEvaluation, "logs", 10, "hash-low");

    const highResponse = await app.request("/api/incidents?severity=HIGH", {
      headers: authHeaders,
    });
    const highBody = (await highResponse.json()) as {
      incidents: IncidentRecord[];
    };
    expect(highBody.incidents).toHaveLength(1);
    expect(highBody.incidents[0]?.severity).toBe("HIGH");

    const searchResponse = await app.request(
      "/api/incidents?search=185.220.101.45",
      { headers: authHeaders },
    );
    const searchBody = (await searchResponse.json()) as {
      incidents: IncidentRecord[];
    };
    expect(searchBody.incidents).toHaveLength(1);
    expect(searchBody.incidents[0]?.iocs[0]?.source_ip).toBe(
      "185.220.101.45",
    );
  });

  it("rejects an invalid severity", async () => {
    const response = await app.request("/api/incidents?severity=SEVERE", {
      headers: authHeaders,
    });

    expect(response.status).toBe(400);
  });
});

describe("triage trigger", () => {
  it("requires auth", async () => {
    const response = await app.request("/api/triage/trigger", {
      method: "POST",
    });

    expect(response.status).toBe(401);
  });

  it("runs a forced triage", async () => {
    const response = await app.request("/api/triage/trigger", {
      method: "POST",
      headers: authHeaders,
    });

    expect(response.status).toBe(200);
    expect(triage.run).toHaveBeenCalledWith(true);
    const body = (await response.json()) as {
      status: string;
      created: boolean;
    };
    expect(body.status).toBe("ok");
    expect(body.created).toBe(true);
  });

  it("rate limits repeated triggers", async () => {
    const headers = {
      ...authHeaders,
      "x-forwarded-for": "192.0.2.77",
    };

    for (let attempt = 1; attempt <= 6; attempt += 1) {
      const response = await app.request("/api/triage/trigger", {
        method: "POST",
        headers,
      });
      expect(response.status).toBe(200);
    }

    const limited = await app.request("/api/triage/trigger", {
      method: "POST",
      headers,
    });
    expect(limited.status).toBe(429);
  });
});

describe("SSE stream", () => {
  it("sends the connected event with a session cookie", async () => {
    const login = await app.request("/api/session", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token: TOKEN }),
    });
    const cookie = login.headers.get("set-cookie")?.split(";")[0] ?? "";

    const response = await app.request("/api/stream", {
      headers: { cookie },
    });

    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain(
      "text/event-stream",
    );

    const reader = response.body?.getReader();
    expect(reader).toBeDefined();
    const first = await reader?.read();
    const text = new TextDecoder().decode(first?.value);
    expect(text).toContain("event: connected");
    await reader?.cancel();
  });
});
