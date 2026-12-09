import crypto from "node:crypto";
import fs from "node:fs/promises";
import { StringDecoder } from "node:string_decoder";
import {
  sanitizeLine,
  type LogWindow,
} from "./collector.js";
import { EventBus } from "./events.js";

export type LogSource = "auth" | "access";

export interface LiveLogEntry {
  seq: number;
  source: LogSource;
  line: string;
  received_at: string;
}

export interface AgentLogStatus {
  watching: boolean;
  auth_log_path: string;
  access_log_path: string;
  last_read_at: string | null;
  last_line_at: string | null;
  total_lines_read: number;
  pending_lines: number;
  recent_lines: number;
  last_batch_at: string | null;
  last_batch_size: number;
  next_analysis_in_ms: number;
  read_interval_ms: number;
  batch_max_lines: number;
  batch_max_wait_ms: number;
  analysis_min_interval_ms: number;
}

export interface ReadyBatch {
  batch_id: string;
  entries: LiveLogEntry[];
  window: LogWindow;
}

export interface LogStreamOptions {
  authLogPath: string;
  accessLogPath: string;
  windowLines: number;
  liveLogLines: number;
  startAt: "end" | "beginning";
  readIntervalMs: number;
  batchMaxLines: number;
  batchMaxWaitMs: number;
  analysisMinIntervalMs: number;
}

export interface LogStreamService {
  tick(): Promise<ReadyBatch | null>;
  getStatus(): AgentLogStatus;
  getRecent(limit?: number): LiveLogEntry[];
  requeue(batch: ReadyBatch): void;
  subscribe(listener: (entries: LiveLogEntry[]) => void): () => void;
}

interface TailState {
  initialized: boolean;
  offset: number;
  partial: string;
  identity: string;
  decoder: StringDecoder;
}

class FileTailer {
  private readonly states = new Map<string, TailState>();

  constructor(
    private readonly startAt: "end" | "beginning",
    private readonly maxReadBytes = 1_048_576,
  ) {}

  async readNew(filePath: string): Promise<string[]> {
    let stat: Awaited<ReturnType<typeof fs.stat>>;
    try {
      stat = await fs.stat(filePath);
    } catch {
      return [];
    }

    if (!stat.isFile()) {
      return [];
    }

    const identity = `${stat.dev}:${stat.ino}:${stat.birthtimeMs}`;
    let state = this.states.get(filePath);

    if (!state) {
      state = {
        initialized: false,
        offset: this.startAt === "end" ? stat.size : 0,
        partial: "",
        identity,
        decoder: new StringDecoder("utf8"),
      };
      this.states.set(filePath, state);
    } else if (state.identity !== identity) {
      state = {
        initialized: false,
        offset: 0,
        partial: "",
        identity,
        decoder: new StringDecoder("utf8"),
      };
      this.states.set(filePath, state);
    }

    if (!state.initialized) {
      state.offset = Math.min(state.offset, stat.size);
      state.initialized = true;
    }

    if (stat.size < state.offset) {
      state.offset = 0;
      state.partial = "";
      state.decoder = new StringDecoder("utf8");
    }

    if (stat.size === state.offset) {
      return [];
    }

    const readSize = Math.min(stat.size - state.offset, this.maxReadBytes);
    const handle = await fs.open(filePath, "r");
    try {
      const buffer = Buffer.alloc(readSize);
      await handle.read(buffer, 0, readSize, state.offset);
      state.offset += readSize;

      const text = state.partial + state.decoder.write(buffer);
      const parts = text.split("\n");
      state.partial = parts.pop() ?? "";

      return parts
        .map((line) => line.replace(/\r$/, ""))
        .filter((line) => line.length > 0);
    } catch {
      return [];
    } finally {
      await handle.close();
    }
  }
}

function combineWindow(entries: LiveLogEntry[]): string {
  const authLines = entries
    .filter((entry) => entry.source === "auth")
    .map((entry) => entry.line);
  const accessLines = entries
    .filter((entry) => entry.source === "access")
    .map((entry) => entry.line);

  return [
    "=== AUTH_LOG ===",
    ...(authLines.length > 0 ? authLines : ["(empty)"]),
    "=== ACCESS_LOG ===",
    ...(accessLines.length > 0 ? accessLines : ["(empty)"]),
  ].join("\n");
}

export function createLogStream(options: LogStreamOptions): LogStreamService {
  const tailer = new FileTailer(options.startAt);
  const bus = new EventBus<LiveLogEntry[]>();
  const recent: LiveLogEntry[] = [];
  const pending: LiveLogEntry[] = [];
  let sequence = 0;
  let firstPendingAt: number | null = null;
  let lastReadAt: number | null = null;
  let lastLineAt: number | null = null;
  let lastBatchAt: number | null = null;
  let lastBatchSize = 0;
  let totalLinesRead = 0;

  const addEntries = (entries: LiveLogEntry[]): void => {
    if (entries.length === 0) {
      return;
    }

    recent.push(...entries);
    if (recent.length > options.liveLogLines) {
      recent.splice(0, recent.length - options.liveLogLines);
    }

    pending.push(...entries);
    if (pending.length > options.liveLogLines) {
      pending.splice(0, pending.length - options.liveLogLines);
    }
    if (firstPendingAt === null) {
      firstPendingAt = Date.now();
    }

    totalLinesRead += entries.length;
    lastLineAt = Date.now();
    bus.publish(entries);
  };

  const toEntries = (source: LogSource, lines: string[]): LiveLogEntry[] =>
    lines.map((line) => {
      sequence += 1;
      return {
        seq: sequence,
        source,
        line: sanitizeLine(line),
        received_at: new Date().toISOString(),
      };
    });

  const buildBatch = (): ReadyBatch | null => {
    if (pending.length === 0) {
      return null;
    }

    const now = Date.now();
    const age = firstPendingAt === null ? 0 : now - firstPendingAt;
    const batchReady =
      pending.length >= options.batchMaxLines ||
      age >= options.batchMaxWaitMs;
    const intervalReady =
      lastBatchAt === null ||
      now - lastBatchAt >= options.analysisMinIntervalMs;

    if (!batchReady || !intervalReady) {
      return null;
    }

    const entries = pending.splice(0, pending.length);
    firstPendingAt = null;
    lastBatchAt = now;
    lastBatchSize = entries.length;

    const windowEntries = recent.slice(-options.windowLines);
    const combinedLogs = combineWindow(windowEntries);
    const windowHash = crypto
      .createHash("sha256")
      .update(combinedLogs, "utf8")
      .digest("hex");

    return {
      batch_id: `batch-${sequence}-${now}`,
      entries,
      window: {
        authLines: windowEntries
          .filter((entry) => entry.source === "auth")
          .map((entry) => entry.line),
        accessLines: windowEntries
          .filter((entry) => entry.source === "access")
          .map((entry) => entry.line),
        combinedLogs,
        windowHash,
      },
    };
  };

  const status = (): AgentLogStatus => {
    const now = Date.now();
    const intervalRemaining =
      lastBatchAt === null
        ? 0
        : Math.max(0, options.analysisMinIntervalMs - (now - lastBatchAt));

    let batchRemaining = 0;
    if (pending.length > 0) {
      const age = firstPendingAt === null ? 0 : now - firstPendingAt;
      const byCount =
        pending.length >= options.batchMaxLines
          ? 0
          : Number.POSITIVE_INFINITY;
      const byTime = Math.max(0, options.batchMaxWaitMs - age);
      batchRemaining = Math.min(byCount, byTime);
    }

    return {
      watching: true,
      auth_log_path: options.authLogPath,
      access_log_path: options.accessLogPath,
      last_read_at:
        lastReadAt === null ? null : new Date(lastReadAt).toISOString(),
      last_line_at:
        lastLineAt === null ? null : new Date(lastLineAt).toISOString(),
      total_lines_read: totalLinesRead,
      pending_lines: pending.length,
      recent_lines: recent.length,
      last_batch_at:
        lastBatchAt === null ? null : new Date(lastBatchAt).toISOString(),
      last_batch_size: lastBatchSize,
      next_analysis_in_ms:
        pending.length === 0
          ? 0
          : Math.max(intervalRemaining, batchRemaining),
      read_interval_ms: options.readIntervalMs,
      batch_max_lines: options.batchMaxLines,
      batch_max_wait_ms: options.batchMaxWaitMs,
      analysis_min_interval_ms: options.analysisMinIntervalMs,
    };
  };

  return {
    async tick(): Promise<ReadyBatch | null> {
      const [authLines, accessLines] = await Promise.all([
        tailer.readNew(options.authLogPath),
        tailer.readNew(options.accessLogPath),
      ]);

      addEntries(toEntries("auth", authLines));
      addEntries(toEntries("access", accessLines));

      lastReadAt = Date.now();
      return buildBatch();
    },

    getStatus(): AgentLogStatus {
      return status();
    },

    getRecent(limit: number = 100): LiveLogEntry[] {
      const safeLimit = Math.min(
        Math.max(Math.trunc(limit), 1),
        options.liveLogLines,
      );
      return recent.slice(-safeLimit);
    },

    requeue(batch: ReadyBatch): void {
      pending.unshift(...batch.entries);
      if (pending.length > options.liveLogLines) {
        pending.splice(options.liveLogLines);
      }
      if (firstPendingAt === null) {
        firstPendingAt = Date.now() - options.batchMaxWaitMs;
      }
    },

    subscribe(listener: (entries: LiveLogEntry[]) => void): () => void {
      return bus.subscribe(listener);
    },
  };
}
