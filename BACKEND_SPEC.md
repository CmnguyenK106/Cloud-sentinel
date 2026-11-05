# Backend Technical Specification: Cloud Sentinel (TypeScript Edition)
**Autonomous Log Triage & Security SRE Assistant — Environment-Parity & T4 Throughput Architecture**

---

## 1. Executive Summary & Architectural Objectives

**Cloud Sentinel** is an automated cloud security monitoring and incident triage system[cite: 1]. Instead of executing heavy language model inference on the host or granting an agent dangerous shell execution privileges, Cloud Sentinel decouples **lightweight in-host telemetry & log collection** from **remote GPU-accelerated language model reasoning**[cite: 1].

This backend specification implements the in-host daemon and orchestration API in **TypeScript (Node.js 22 LTS / Hono)**, engineered around three core systems principles:

1. **Twelve-Factor Environment Parity (Local Laptop $\leftrightarrow$ OCI Cloud):** The backend runs identically on a developer laptop and an Oracle Cloud Infrastructure (OCI) `VM.Standard.A1.Flex` (ARM64) instance strictly via `.env` configuration without code changes.
2. **NVIDIA T4 Hardware Compatibility (No `bfloat16`):** Google Colab's NVIDIA Tesla T4 GPU uses the Turing microarchitecture (`SM_75`), which lacks native hardware support for `bfloat16` (`bf16`). The inference node strictly enforces `float16` (`fp16`) weights/activations[cite: 1] with `awq_marlin` 4-bit quantization kernels.
3. **High-Throughput Tunnel & GPU Orchestration:** Maximizes token throughput over the Cloudflare Quick Tunnel[cite: 1] using a **Single-Flight Concurrency Mutex**, **SHA-256 Dirty-Window Deduplication**, **vLLM Automatic Prefix Caching (APC)**, and **Guided JSON Decoding**.

---

## 2. End-to-End System Architecture & Data Orchestration

```mermaid
flowchart TB
    subgraph Host["Host Runtime (Local Laptop OR OCI ARM64 VM)"]
        subgraph Sources["Ingestion & Telemetry Sources"]
            L1["OS Auth Log<br/>(./mock_logs/auth.log OR /var/log/auth.log)"]
            L2["Web Access Log<br/>(./mock_logs/access.log OR /var/log/nginx/access.log)"]
            L3["Host Telemetry<br/>(node:os CPU/RAM + OCI IMDSv2 w/ Local Fallback)"]
        end

        subgraph TSBackend["Cloud Sentinel TypeScript Backend (Node.js / Hono)"]
            C1["16KB Byte-Offset Tail Reader"]
            C2["Compiled Regex Redaction Engine<br/>(Strip Tokens, Passwords, PII)"]
            C3["SHA-256 Dirty-Window Deduplicator"]
            C4["Single-Flight Concurrency Mutex"]
            DB[("SQLite3 WAL Store<br/>(sentinel.db)")]
            API["REST & SSE Broadcaster<br/>(Port 8501)"]
        end
    end

    subgraph Bridge["Encrypted Transport Layer"]
        CF["Cloudflare Quick Tunnel<br/>(*.trycloudflare.com / HTTP Keep-Alive)"]
    end

    subgraph GPU["Remote Inference Node (Google Colab T4 GPU - SM_75)"]
        VLLM["vLLM OpenAI-Compatible Server<br/>(--dtype float16 --quantization awq_marlin)"]
        APC["Automatic Prefix Cache<br/>(Cached System Prompt KV Blocks)"]
        QWEN["Qwen 3.5 9B Instruct AWQ<br/>(Guided JSON Schema Decoding)"]
    end

    subgraph Clients["Operator Delivery & Alerting"]
        UI["Frontend Web Dashboard<br/>(GET /api/dashboard, POST /api/triage/trigger, GET /api/stream)"]
        HOOK["Webhook Alerting<br/>(Discord / Slack on HIGH or CRITICAL)"]
    end

    L1 --> C1
    L2 --> C1
    C1 --> C2
    C2 --> C3
    L3 --> C4
    C3 -- "New Log Hash" --> C4
    C3 -. "Unchanged Hash (Skip GPU)" .-> API

    C4 == "1. Outbound HTTPS POST (Keep-Alive)" ==> CF
    CF ==> VLLM
    VLLM <--> APC
    APC <--> QWEN
    VLLM == "2. Strict Zod-Validated JSON" ==> CF
    CF ==> C4

    C4 --> DB
    DB <--> API
    C4 -- "3a. Broadcast SSE Event" --> API
    API <--> UI
    C4 -- "3b. If HIGH / CRITICAL" --> HOOK
```

---

## 3. Technology Stack & Justification

| Layer | Technology | Role & Engineering Justification |
| :--- | :--- | :--- |
| **Backend Runtime** | **Node.js 22+ LTS** (with `tsx`) | Native `fetch`, `AbortSignal.timeout`, and non-blocking I/O on both x86_64/ARM64 laptops and OCI Ampere A1 VMs. |
| **HTTP & Realtime API** | **Hono** (`@hono/node-server`) | Ultra-lightweight web framework supporting REST endpoints and native **Server-Sent Events (`streamSSE`)** for real-time UI updates. |
| **Data Contracts** | **Zod** + `zod-to-json-schema` | Single source of truth: defines static TypeScript types, generates the JSON Schema for vLLM Guided Decoding, and validates responses at runtime. |
| **Local Persistence** | **SQLite3** (`better-sqlite3` in `WAL` mode) | Write-Ahead Logging (`WAL`) guarantees concurrent non-blocking reads/writes without external database overhead. |
| **Security & Isolation** | **`node:fs/promises`** + **`node:os`** | Zero shell execution (`child_process` is strictly prohibited), eliminating arbitrary command injection risks[cite: 1]. |
| **Transport Tunnel** | **Cloudflare Quick Tunnel (`cloudflared`)** | Exposes the remote Colab port `8000` via an outbound-only encrypted HTTPS tunnel[cite: 1]. |
| **GPU Inference Engine** | **vLLM** (`Qwen3.5-9B-Instruct-AWQ`) | Configured with `--dtype float16`[cite: 1], `--quantization awq_marlin`, and `--enable-prefix-caching` for Turing T4 compatibility and low latency. |

---

## 4. Remote GPU Node Specification (Google Colab T4)

### 4.1. Hardware & VRAM Budget (NVIDIA Tesla T4 — 16 GB GDDR6)
* **Architecture Constraint:** NVIDIA Turing (`SM_75`) does **not** support `bfloat16`. All model weights, activations, and KV caches must run in `float16` (`fp16`)[cite: 1].
* **Memory Allocation:**
  * 4-bit AWQ Model Weights: $\approx 6.8\text{ GB}$ to $7.4\text{ GB}$[cite: 1]
  * KV Cache & Activations (`--max-model-len 4096`): $\approx 4.5\text{ GB}$[cite: 1]
  * Total VRAM Footprint: $\approx 12.0\text{ GB}$ (safely under the 14.7 GB usable threshold)[cite: 1]

### 4.2. Colab Setup & Launch Script
Run the following cells on a Google Colab **T4 GPU** runtime[cite: 1]:

```bash
# Cell 1: Install vLLM and Cloudflared
!pip install -q vllm
!wget -q [https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64.deb](https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64.deb)
!dpkg -i cloudflared-linux-amd64.deb
```

```python
# Cell 2: Start Cloudflare Quick Tunnel in background & extract Public HTTPS URL
import subprocess, time, re

tunnel_proc = subprocess.Popen(
    ["cloudflared", "tunnel", "--url", "http://localhost:8000"],
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    text=True
)
time.sleep(5)
for _ in range(40):
    line = tunnel_proc.stdout.readline()
    match = re.search(r"https://[-a-zA-Z0-9]+\.trycloudflare\.com", line)
    if match:
        print(f"TUNNEL_URL={match.group(0)}")
        break
```

```bash
# Cell 3: Launch vLLM with FP16, AWQ Marlin Kernels, and Prefix Caching
!vllm serve Qwen/Qwen3.5-9B-Instruct-AWQ \
  --host 0.0.0.0 \
  --port 8000 \
  --dtype float16 \
  --quantization awq_marlin \
  --max-model-len 4096 \
  --max-num-seqs 4 \
  --enable-prefix-caching \
  --gpu-memory-utilization 0.88
```

---

## 5. Backend Project Structure & Environment Configuration

### 5.1. Directory Layout
```text
cloud-sentinel-backend/
├── package.json
├── tsconfig.json
├── .env.local                # Local laptop configuration (uses ./mock_logs)
├── .env.production           # OCI ARM64 VM configuration (uses /var/log)
├── mock_logs/                # Auto-created in development mode
│   ├── auth.log
│   └── access.log
└── src/
    ├── config.ts             # Environment-parity configuration validator
    ├── schema.ts             # Zod data contracts & SQLite WAL repository
    ├── collector.ts          # 16KB tail reader, Regex scrubber, SHA-256 hasher, IMDSv2
    ├── llmClient.ts          # Single-flight mutex, deduplicator & vLLM client
    └── index.ts              # Hono REST API, SSE stream & background timer
```

### 5.2. Package Configuration (`package.json` & `tsconfig.json`)

**`package.json`:**
```json
{
  "name": "cloud-sentinel-backend",
  "version": "1.0.0",
  "type": "module",
  "scripts": {
    "dev": "ENV_FILE=.env.local tsx watch src/index.ts",
    "start:prod": "ENV_FILE=.env.production tsx src/index.ts"
  },
  "dependencies": {
    "@hono/node-server": "^1.13.7",
    "better-sqlite3": "^11.7.0",
    "dotenv": "^16.4.7",
    "hono": "^4.6.14",
    "zod": "^3.24.1",
    "zod-to-json-schema": "^3.24.1"
  },
  "devDependencies": {
    "@types/better-sqlite3": "^7.6.12",
    "@types/node": "^22.10.2",
    "tsx": "^4.19.2",
    "typescript": "^5.7.2"
  }
}
```

**`tsconfig.json`:**
```json
{
  "compilerOptions": {
    "target": "ES2022",
    "module": "NodeNext",
    "moduleResolution": "NodeNext",
    "strict": true,
    "esModuleInterop": true,
    "skipLibCheck": true,
    "outDir": "./dist"
  },
  "include": ["src/**/*"]
}
```

### 5.3. Environment Files (`.env.local` vs `.env.production`)

**`.env.local` (Laptop Development):**
```ini
NODE_ENV=development
PORT=8501
AUTH_LOG_PATH=./mock_logs/auth.log
ACCESS_LOG_PATH=./mock_logs/access.log
DB_PATH=./sentinel_local.db
SLIDING_WINDOW_LINES=25
POLL_INTERVAL_MS=60000
TUNNEL_URL=[https://replace-with-your-colab.trycloudflare.com](https://replace-with-your-colab.trycloudflare.com)
MODEL_ID=Qwen/Qwen3.5-9B-Instruct-AWQ
WEBHOOK_URL=
```

**`.env.production` (OCI Cloud VM):**
```ini
NODE_ENV=production
PORT=8501
AUTH_LOG_PATH=/var/log/auth.log
ACCESS_LOG_PATH=/var/log/nginx/access.log
DB_PATH=/opt/cloud-sentinel/sentinel.db
SLIDING_WINDOW_LINES=25
POLL_INTERVAL_MS=60000
TUNNEL_URL=[https://replace-with-your-colab.trycloudflare.com](https://replace-with-your-colab.trycloudflare.com)
MODEL_ID=Qwen/Qwen3.5-9B-Instruct-AWQ
WEBHOOK_URL=[https://discord.com/api/webhooks/](https://discord.com/api/webhooks/)...
```

---

## 6. Core Backend Implementation Code

### 6.1. Environment Configuration Loader (`src/config.ts`)
```typescript
import dotenv from "dotenv";
import { z } from "zod";

dotenv.config({ path: process.env.ENV_FILE || ".env.local" });

const ConfigSchema = z.object({
  NODE_ENV: z.enum(["development", "production"]).default("development"),
  PORT: z.coerce.number().default(8501),
  AUTH_LOG_PATH: z.string().default("./mock_logs/auth.log"),
  ACCESS_LOG_PATH: z.string().default("./mock_logs/access.log"),
  DB_PATH: z.string().default("./sentinel_local.db"),
  SLIDING_WINDOW_LINES: z.coerce.number().default(25),
  POLL_INTERVAL_MS: z.coerce.number().default(60000),
  TUNNEL_URL: z.string().url("TUNNEL_URL must be a valid https://*.trycloudflare.com URL"),
  MODEL_ID: z.string().default("Qwen/Qwen3.5-9B-Instruct-AWQ"),
  WEBHOOK_URL: z.string().optional().default(""),
});

export const CONFIG = ConfigSchema.parse(process.env);
```

### 6.2. Data Contracts & SQLite WAL Store (`src/schema.ts`)
```typescript
import Database from "better-sqlite3";
import { z } from "zod";
import { zodToJsonSchema } from "zod-to-json-schema";
import { CONFIG } from "./config.js";

// 1. Sub-schema for Indicators of Compromise (Forensics Table)
export const IoCSchema = z.object({
  source_ip: z.string(),
  target_account: z.string(),
  queried_path: z.string(),
});

// 2. Enforced LLM Output Schema
export const TriageEvaluationSchema = z.object({
  threat_category: z.enum(["BRUTE_FORCE", "PROBE_SCAN", "AUTH_FAILURE", "BENIGN"]),
  severity: z.enum(["LOW", "MEDIUM", "HIGH", "CRITICAL"]),
  summary: z.string(),
  iocs: z.array(IoCSchema),
  recommended_mitigation: z.array(z.string()),
});

export type IoCItem = z.infer<typeof IoCSchema>;
export type TriageEvaluation = z.infer<typeof TriageEvaluationSchema>;

// 3. Complete Record Stored in SQLite & Sent to Frontend
export interface IncidentRecord extends TriageEvaluation {
  id: number;
  timestamp: string;
  latency_ms: number;
  raw_sanitized_logs: string;
}

const rawJsonSchema = zodToJsonSchema(TriageEvaluationSchema, "triage_schema");
export const VLLM_JSON_SCHEMA = rawJsonSchema.definitions?.triage_schema ?? rawJsonSchema;

// 4. SQLite WAL Database Initialization
const db = new Database(CONFIG.DB_PATH);
db.pragma("journal_mode = WAL");
db.exec(`
  CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    threat_category TEXT NOT NULL,
    severity TEXT NOT NULL,
    summary TEXT NOT NULL,
    iocs_json TEXT NOT NULL,
    mitigation_json TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    raw_sanitized_logs TEXT NOT NULL
  );
`);

export const IncidentRepo = {
  insert(evalData: TriageEvaluation, rawLogs: string, latencyMs: number): IncidentRecord {
    const timestamp = new Date().toISOString();
    const stmt = db.prepare(`
      INSERT INTO incidents (timestamp, threat_category, severity, summary, iocs_json, mitigation_json, latency_ms, raw_sanitized_logs)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
    const info = stmt.run(
      timestamp,
      evalData.threat_category,
      evalData.severity,
      evalData.summary,
      JSON.stringify(evalData.iocs),
      JSON.stringify(evalData.recommended_mitigation),
      latencyMs,
      rawLogs
    );
    return {
      id: Number(info.lastInsertRowid),
      timestamp,
      latency_ms: latencyMs,
      raw_sanitized_logs: rawLogs,
      ...evalData,
    };
  },

  getRecent(limit = 25): IncidentRecord[] {
    const rows = db.prepare(`SELECT * FROM incidents ORDER BY id DESC LIMIT ?`).all(limit) as any[];
    return rows.map((r) => ({
      id: r.id,
      timestamp: r.timestamp,
      threat_category: r.threat_category,
      severity: r.severity,
      summary: r.summary,
      iocs: JSON.parse(r.iocs_json),
      recommended_mitigation: JSON.parse(r.mitigation_json),
      latency_ms: r.latency_ms,
      raw_sanitized_logs: r.raw_sanitized_logs,
    }));
  },
};
```

### 6.3. Ingestion, Local Sanitizer & Telemetry Collector (`src/collector.ts`)
```typescript
import fs from "node:fs/promises";
import os from "node:os";
import crypto from "node:crypto";
import { CONFIG } from "./config.js";

export interface HostTelemetry {
  environment: string;
  cpu_load_1m: number;
  ram_usage_percent: number;
  uptime_hours: number;
  oci_instance_id: string;
  oci_shape: string;
  oci_ad: string;
}

const REDACTION_RULES: Array<{ pattern: RegExp; replacement: string }> = [
  { pattern: /(authorization:\s*bearer\s+)[a-zA-Z0-9_\-\.]+/gi, replacement: "$1[REDACTED]" },
  { pattern: /(password|passwd|pwd|secret|token|api_key)\s*[=:]\s*[^\s&"']+/gi, replacement: "$1=[REDACTED]" },
  { pattern: /(cookie:\s*[^;\s]+=)[^;\s]+/gi, replacement: "$1[REDACTED]" },
  { pattern: /[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+/g, replacement: "[REDACTED_EMAIL]" },
];

export function sanitizeLine(line: string): string {
  return REDACTION_RULES.reduce((acc, r) => acc.replace(r.pattern, r.replacement), line);
}

// Reads only the last 16KB of the file for O(1) memory & I/O overhead
async function readTailLines(filePath: string, maxLines: number): Promise<string[]> {
  try {
    const handle = await fs.open(filePath, "r");
    try {
      const stat = await handle.stat();
      if (stat.size === 0) return [];
      const readSize = Math.min(stat.size, 16 * 1024);
      const buffer = Buffer.alloc(readSize);
      await handle.read(buffer, 0, readSize, stat.size - readSize);
      const lines = buffer.toString("utf-8").trim().split("\n").filter(Boolean);
      return lines.slice(-maxLines).map(sanitizeLine);
    } finally {
      await handle.close();
    }
  } catch {
    return [];
  }
}

export async function getSanitizedLogWindow(): Promise<{ combinedLogs: string; windowHash: string }> {
  const [authLines, accessLines] = await Promise.all([
    readTailLines(CONFIG.AUTH_LOG_PATH, CONFIG.SLIDING_WINDOW_LINES),
    readTailLines(CONFIG.ACCESS_LOG_PATH, CONFIG.SLIDING_WINDOW_LINES),
  ]);

  const combinedLogs = [
    "=== AUTH_LOG ===",
    ...(authLines.length ? authLines : ["(empty)"]),
    "=== ACCESS_LOG ===",
    ...(accessLines.length ? accessLines : ["(empty)"]),
  ].join("\n");

  const windowHash = crypto.createHash("sha256").update(combinedLogs).digest("hex");
  return { combinedLogs, windowHash };
}

export async function collectHostTelemetry(): Promise<HostTelemetry> {
  const totalMem = os.totalmem();
  const ramPercent = Number((((totalMem - os.freemem()) / totalMem) * 100).toFixed(1));
  const cpuLoad = Number(os.loadavg()[0].toFixed(2));
  const uptimeHours = Number((os.uptime() / 3600).toFixed(2));

  let oci = { id: "local-laptop-sim", shape: "VM.Standard.A1.Flex (Sim)", ad: "LOCAL-AD-1" };

  try {
    const res = await fetch("[http://169.254.169.254/opc/v2/instance/](http://169.254.169.254/opc/v2/instance/)", {
      headers: { Authorization: "Bearer Oracle" },
      signal: AbortSignal.timeout(800),
    });
    if (res.ok) {
      const data = (await res.json()) as Record<string, string>;
      oci = {
        id: data.id ? `...${data.id.slice(-12)}` : "oci-unknown",
        shape: data.shape ?? "VM.Standard.A1.Flex",
        ad: data.availabilityDomain ?? "OCI-AD",
      };
    }
  } catch {
    // Graceful fallback on local laptop
  }

  return {
    environment: CONFIG.NODE_ENV,
    cpu_load_1m: cpuLoad,
    ram_usage_percent: ramPercent,
    uptime_hours: uptimeHours,
    oci_instance_id: oci.id,
    oci_shape: oci.shape,
    oci_ad: oci.ad,
  };
}
```

### 6.4. Single-Flight & Prefix-Cached vLLM Dispatcher (`src/llmClient.ts`)
```typescript
import { CONFIG } from "./config.js";
import {
  IncidentRecord,
  IncidentRepo,
  TriageEvaluationSchema,
  VLLM_JSON_SCHEMA,
} from "./schema.js";
import { collectHostTelemetry, getSanitizedLogWindow } from "./collector.js";

// Static system prompt ensures 100% cache hit on vLLM Automatic Prefix Caching (APC)
const STATIC_SYSTEM_PROMPT = `You are Cloud Sentinel, an autonomous SOC & SRE log triage engine.
Analyze the sanitized AUTH_LOG, ACCESS_LOG, and Host Telemetry.
Classification Rules:
- Rapid failed SSH logins (Invalid user / Failed password) -> BRUTE_FORCE (HIGH or CRITICAL)
- Sensitive URI probing (/.env, /wp-login.php, /phpmyadmin, /actuator, /.git) -> PROBE_SCAN (MEDIUM or HIGH)
- Isolated authentication failure -> AUTH_FAILURE (LOW or MEDIUM)
- Routine GET / or /health 200 OK traffic -> BENIGN (LOW)
Return compact JSON matching the enforced schema.`;

let inFlightPromise: Promise<IncidentRecord> | null = null;
let lastEvaluatedHash: string | null = null;
let lastEvaluatedRecord: IncidentRecord | null = null;

export async function runTriagePipeline(force = false): Promise<{
  record: IncidentRecord;
  deduplicated: boolean;
}> {
  // 1. Single-Flight Mutex: coalesce concurrent callers onto the active GPU request
  if (inFlightPromise) {
    const record = await inFlightPromise;
    return { record, deduplicated: true };
  }

  const { combinedLogs, windowHash } = await getSanitizedLogWindow();

  // 2. Dirty-Window Deduplication: skip GPU call if log window is unchanged
  if (!force && windowHash === lastEvaluatedHash && lastEvaluatedRecord) {
    return { record: lastEvaluatedRecord, deduplicated: true };
  }

  inFlightPromise = (async () => {
    const startTime = performance.now();
    const telemetry = await collectHostTelemetry();

    const response = await fetch(`${CONFIG.TUNNEL_URL.replace(/\/$/, "")}/v1/chat/completions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Connection: "keep-alive",
      },
      body: JSON.stringify({
        model: CONFIG.MODEL_ID,
        messages: [
          { role: "system", content: STATIC_SYSTEM_PROMPT },
          {
            role: "user",
            content: `TELEMETRY: ${JSON.stringify(telemetry)}\n\n${combinedLogs}`,
          },
        ],
        temperature: 0.0,
        max_tokens: 512,
        response_format: {
          type: "json_schema",
          json_schema: {
            name: "triage_schema",
            strict: true,
            schema: VLLM_JSON_SCHEMA,
          },
        },
      }),
      signal: AbortSignal.timeout(35_000),
    });

    if (!response.ok) {
      throw new Error(`vLLM HTTP ${response.status}: ${await response.text()}`);
    }

    const body = (await response.json()) as {
      choices: Array<{ message: { content: string } }>;
    };
    const rawJson = body.choices[0]?.message?.content;
    if (!rawJson) throw new Error("Empty completion returned by vLLM node");

    const validatedEval = TriageEvaluationSchema.parse(JSON.parse(rawJson));
    const latencyMs = Math.round(performance.now() - startTime);

    const savedRecord = IncidentRepo.insert(validatedEval, combinedLogs, latencyMs);
    lastEvaluatedHash = windowHash;
    lastEvaluatedRecord = savedRecord;

    if (["HIGH", "CRITICAL"].includes(savedRecord.severity) && CONFIG.WEBHOOK_URL) {
      fetch(CONFIG.WEBHOOK_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          content: `🚨 **[${savedRecord.severity}] ${savedRecord.threat_category}** (${latencyMs}ms)\n${savedRecord.summary}`,
        }),
      }).catch(() => {});
    }

    return savedRecord;
  })();

  try {
    const record = await inFlightPromise;
    return { record, deduplicated: false };
  } finally {
    inFlightPromise = null;
  }
}
```

### 6.5. HTTP API, SSE Stream & Scheduler (`src/index.ts`)
```typescript
import fs from "node:fs";
import path from "node:path";
import { serve } from "@hono/node-server";
import { Hono } from "hono";
import { cors } from "hono/cors";
import { streamSSE } from "hono/streaming";
import { CONFIG } from "./config.js";
import { IncidentRecord, IncidentRepo } from "./schema.js";
import { collectHostTelemetry } from "./collector.js";
import { runTriagePipeline } from "./llmClient.js";

// Auto-initialize mock_logs directory when running on local laptop
if (CONFIG.NODE_ENV === "development") {
  for (const filePath of [CONFIG.AUTH_LOG_PATH, CONFIG.ACCESS_LOG_PATH]) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    if (!fs.existsSync(filePath)) fs.writeFileSync(filePath, "");
  }
}

const app = new Hono();
app.use("/*", cors());

const sseSubscribers = new Set<(record: IncidentRecord) => void>();

function broadcastIncident(record: IncidentRecord) {
  for (const send of sseSubscribers) send(record);
}

// GET /api/dashboard — Initial Frontend State Hydration
app.get("/api/dashboard", async (c) => {
  const telemetry = await collectHostTelemetry();
  const incidents = IncidentRepo.getRecent(25);
  const forensics = incidents.flatMap((inc) =>
    inc.iocs.map((ioc) => ({
      incident_id: inc.id,
      timestamp: inc.timestamp,
      severity: inc.severity,
      category: inc.threat_category,
      ...ioc,
    }))
  );
  return c.json({ telemetry, incidents, forensics });
});

// POST /api/triage/trigger — Manual "Run Analysis Now" Trigger
app.post("/api/triage/trigger", async (c) => {
  try {
    const { record, deduplicated } = await runTriagePipeline(true);
    broadcastIncident(record);
    return c.json({ status: "ok", deduplicated, incident: record });
  } catch (err) {
    return c.json({ status: "error", message: (err as Error).message }, 502);
  }
});

// GET /api/stream — Real-Time Server-Sent Events (SSE) Feed
app.get("/api/stream", (c) =>
  streamSSE(c, async (stream) => {
    const push = (record: IncidentRecord) => {
      stream.writeSSE({ event: "new_incident", data: JSON.stringify(record) });
    };
    sseSubscribers.add(push);
    stream.onAbort(() => sseSubscribers.delete(push));
    while (true) await stream.sleep(15000);
  })
);

// Scheduled Background Polling Loop
setInterval(async () => {
  try {
    const { record, deduplicated } = await runTriagePipeline(false);
    if (!deduplicated) {
      console.log(`[Triage] #${record.id} ${record.threat_category} (${record.severity}) in ${record.latency_ms}ms`);
      broadcastIncident(record);
    }
  } catch (err) {
    console.error(`[Triage Loop Error]: ${(err as Error).message}`);
  }
}, CONFIG.POLL_INTERVAL_MS);

serve({ fetch: app.fetch, port: CONFIG.PORT }, (info) => {
  console.log(`Cloud Sentinel Backend [${CONFIG.NODE_ENV}] running on http://localhost:${info.port}`);
  console.log(`Remote vLLM Tunnel: ${CONFIG.TUNNEL_URL}`);
});
```

---

## 7. Backend $\leftrightarrow$ Frontend API Contract

| Endpoint | Method | Purpose | Response Payload Structure |
| :--- | :--- | :--- | :--- |
| `/api/dashboard` | `GET` | Hydrates all 3 UI panels (Telemetry Header, Incident Timeline, Forensics Table) on load[cite: 1]. | `{ telemetry: HostTelemetry, incidents: IncidentRecord[], forensics: FlattenedIoC[] }` |
| `/api/triage/trigger` | `POST` | Triggered by the **"Run Analysis Now"** button; forces immediate GPU evaluation[cite: 1]. | `{ status: "ok", deduplicated: boolean, incident: IncidentRecord }` |
| `/api/stream` | `GET` (SSE) | Pushes live `new_incident` events to the browser whenever background or manual triage completes[cite: 1]. | `event: new_incident` <br/> `data: <JSON IncidentRecord>` |

---

## 8. Local Verification & Cloud Migration Checklist

### 8.1. Local Laptop Chaos Verification
1. Start the backend in development mode:
   ```bash
   npm install
   npm run dev
   ```
2. Inject simulated attacks (SSH Brute Force + Web Probe with Secret Token)[cite: 1] into `./mock_logs/`:
   ```bash
   cat << 'EOF' >> ./mock_logs/auth.log
   Oct 19 15:10:01 sentinel-vm sshd[4101]: Failed password for invalid user admin from 185.220.101.45 port 54321 ssh2
   Oct 19 15:10:02 sentinel-vm sshd[4102]: Failed password for root from 185.220.101.45 port 54324 ssh2
   Oct 19 15:10:03 sentinel-vm sshd[4103]: Failed password for invalid user oracle from 185.220.101.45 port 54328 ssh2
   EOF

   cat << 'EOF' >> ./mock_logs/access.log
   185.220.101.45 - - [19/Oct/2026:15:10:04 +0000] "GET /.env?api_key=sk_live_99887766 HTTP/1.1" 404 153 "-" "Mozilla/5.0"
   185.220.101.45 - - [19/Oct/2026:15:10:05 +0000] "GET /wp-login.php HTTP/1.1" 404 153 "-" "Custom-Scanner/1.0"
   EOF
   ```
3. Trigger an immediate triage cycle and inspect the sanitized JSON output:
   ```bash
   curl -s -X POST http://localhost:8501/api/triage/trigger | jq
   ```

### 8.2. Zero-Code Migration to OCI ARM64 VM
1. Provision an OCI `VM.Standard.A1.Flex` instance (Ubuntu 24.04 LTS ARM64)[cite: 1].
2. Create the least-privilege user with `adm` group log access[cite: 1]:
   ```bash
   sudo useradd -r -m -d /opt/cloud-sentinel -s /usr/sbin/nologin -G adm sentinel-agent
   ```
3. Copy the repository to `/opt/cloud-sentinel`, configure `.env.production`, and launch via:
   ```bash
   npm run start:prod
   ```