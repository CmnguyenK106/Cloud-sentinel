import {
  getSanitizedLogWindow,
  type LogWindow,
  type LogWindowOptions,
} from "./collector.js";
import type { AppConfig } from "./config.js";
import type { Logger } from "./logger.js";
import type { LlmClient } from "./llmClient.js";
import type { IncidentRecord } from "./schema.js";
import type { IncidentRepository } from "./schema.db.js";
import type { HostTelemetry } from "./telemetry.js";
import type { WebhookNotifier } from "./webhook.js";

export interface TriageRunResult {
  record: IncidentRecord;
  deduplicated: boolean;
  created: boolean;
}

export interface TriageService {
  run(force?: boolean, windowOverride?: LogWindow): Promise<TriageRunResult>;
}

export interface TriageDependencies {
  config: Pick<
    AppConfig,
    "AUTH_LOG_PATH" | "ACCESS_LOG_PATH" | "SLIDING_WINDOW_LINES" | "TAIL_BYTES"
  >;
  repository: IncidentRepository;
  llm: LlmClient;
  getTelemetry: () => Promise<HostTelemetry>;
  logger: Logger;
  getLogWindow?: (options: LogWindowOptions) => Promise<LogWindow>;
  onIncident?: (record: IncidentRecord) => void;
  notifyWebhook?: WebhookNotifier;
}

export function createTriageService(
  dependencies: TriageDependencies,
): TriageService {
  let inFlight: Promise<TriageRunResult> | null = null;

  const execute = async (
    force: boolean,
    windowOverride?: LogWindow,
  ): Promise<TriageRunResult> => {
    const readWindow = dependencies.getLogWindow ?? getSanitizedLogWindow;
    const window =
      windowOverride ??
      (await readWindow({
        authLogPath: dependencies.config.AUTH_LOG_PATH,
        accessLogPath: dependencies.config.ACCESS_LOG_PATH,
        maxLines: dependencies.config.SLIDING_WINDOW_LINES,
        maxBytes: dependencies.config.TAIL_BYTES,
      }));

    if (!force) {
      const existing = dependencies.repository.findByWindowHash(
        window.windowHash,
      );
      if (existing) {
        return { record: existing, deduplicated: true, created: false };
      }
    }

    const telemetry = await dependencies.getTelemetry();
    const startedAt = performance.now();
    const evaluation = await dependencies.llm.evaluate({
      telemetry,
      logs: window.combinedLogs,
    });
    const latencyMs = Math.round(performance.now() - startedAt);

    const record = dependencies.repository.insert(
      evaluation,
      window.combinedLogs,
      latencyMs,
      window.windowHash,
    );

    if (dependencies.onIncident) {
      try {
        dependencies.onIncident(record);
      } catch (error) {
        dependencies.logger.warn("triage.broadcast_failed", {
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }

    if (dependencies.notifyWebhook) {
      void dependencies.notifyWebhook(record).catch((error: unknown) => {
        dependencies.logger.warn("webhook.failed", {
          incident_id: record.id,
          error: error instanceof Error ? error.message : String(error),
        });
      });
    }

    dependencies.logger.info("triage.created", {
      incident_id: record.id,
      threat_category: record.threat_category,
      severity: record.severity,
      latency_ms: latencyMs,
    });

    return { record, deduplicated: false, created: true };
  };

  return {
    async run(
      force: boolean = false,
      windowOverride?: LogWindow,
    ): Promise<TriageRunResult> {
      if (inFlight) {
        const result = await inFlight;
        return { ...result, deduplicated: true, created: false };
      }

      const promise = execute(force, windowOverride);
      inFlight = promise;

      try {
        return await promise;
      } finally {
        if (inFlight === promise) {
          inFlight = null;
        }
      }
    },
  };
}
