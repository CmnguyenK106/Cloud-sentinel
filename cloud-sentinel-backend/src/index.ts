import { serve } from "@hono/node-server";
import { createApp } from "./app.js";
import { CONFIG } from "./config.js";
import { EventBus } from "./events.js";
import {
  createHttpLlmClient,
  createLlmStatusChecker,
} from "./llmClient.js";
import { createLogNodeClient } from "./logNodeClient.js";
import { createLogStream } from "./logStream.js";
import { createLogger } from "./logger.js";
import type { IncidentRecord } from "./schema.js";
import {
  createIncidentRepository,
  openDatabase,
} from "./schema.db.js";
import { collectHostTelemetry } from "./telemetry.js";
import { createTriageService } from "./triage.js";
import { createWebhookNotifier } from "./webhook.js";

const logger = createLogger(CONFIG.LOG_LEVEL);
const database = openDatabase(CONFIG.DB_PATH);
const repository = createIncidentRepository(database);

const llmBaseUrl = CONFIG.LLM_BASE_URL ?? "http://127.0.0.1:8000";
if (!CONFIG.LLM_BASE_URL) {
  logger.warn("llm.base_url_missing", {
    fallback: llmBaseUrl,
    llm_mode: CONFIG.LLM_MODE,
  });
}

if (!CONFIG.API_AUTH_TOKEN) {
  logger.warn("auth.disabled", {
    message: "API_AUTH_TOKEN is empty. The API has no access control.",
  });
}

const llm = createHttpLlmClient({
  baseUrl: llmBaseUrl,
  apiKey: CONFIG.LLM_API_KEY,
  model: CONFIG.LLM_MODEL,
  chatPath: CONFIG.LLM_CHAT_PATH,
  responseFormat: CONFIG.LLM_RESPONSE_FORMAT,
  thinking: CONFIG.LLM_THINKING,
  reasoningEffort: CONFIG.LLM_REASONING_EFFORT,
  maxTokens: CONFIG.LLM_MAX_TOKENS,
  timeoutMs: CONFIG.LLM_TIMEOUT_MS,
  maxRetries: CONFIG.LLM_MAX_RETRIES,
  logger,
});

const getLlmStatus = createLlmStatusChecker({
  baseUrl: llmBaseUrl,
  apiKey: CONFIG.LLM_API_KEY,
  model: CONFIG.LLM_MODEL,
  modelsPath: CONFIG.LLM_MODELS_PATH,
  timeoutMs: 5_000,
  cacheTtlMs: 15_000,
});

const logStream = createLogStream({
  authLogPath: CONFIG.AUTH_LOG_PATH,
  accessLogPath: CONFIG.ACCESS_LOG_PATH,
  windowLines: CONFIG.SLIDING_WINDOW_LINES,
  liveLogLines: CONFIG.LIVE_LOG_LINES,
  startAt: CONFIG.LOG_START_AT,
  readIntervalMs: CONFIG.LOG_READ_INTERVAL_MS,
  batchMaxLines: CONFIG.BATCH_MAX_LINES,
  batchMaxWaitMs: CONFIG.BATCH_MAX_WAIT_MS,
  analysisMinIntervalMs: CONFIG.ANALYSIS_MIN_INTERVAL_MS,
});

const logNode = CONFIG.LOG_NODE_URL
  ? createLogNodeClient({
      baseUrl: CONFIG.LOG_NODE_URL,
      token: CONFIG.LOG_NODE_TOKEN,
      logger,
    })
  : undefined;

const events = new EventBus<IncidentRecord>();

const notifyWebhook = createWebhookNotifier({
  url: CONFIG.WEBHOOK_URL,
  format: CONFIG.WEBHOOK_FORMAT,
  logger,
});

const getTelemetry = () =>
  collectHostTelemetry({
    environment: CONFIG.NODE_ENV,
    cloudProvider: CONFIG.CLOUD_PROVIDER,
    imdsEnabled: CONFIG.IMDS_ENABLED,
    ociInstanceId: CONFIG.OCI_INSTANCE_ID || undefined,
    ociShape: CONFIG.OCI_SHAPE || undefined,
    ociAd: CONFIG.OCI_AD || undefined,
  });

const triage = createTriageService({
  config: CONFIG,
  repository,
  llm,
  getTelemetry,
  logger,
  onIncident: (record) => {
    events.publish(record);
  },
  notifyWebhook,
});

const app = createApp({
  config: CONFIG,
  repository,
  triage,
  getTelemetry,
  logger,
  events,
  getLlmStatus,
  logStream,
  logNode,
});

let logTickInProgress = false;
let analysisInProgress = false;

const tickLogs = async (): Promise<void> => {
  if (logTickInProgress) {
    return;
  }

  logTickInProgress = true;
  try {
    const batch = await logStream.tick();
    if (!batch) {
      return;
    }

    if (analysisInProgress) {
      logStream.requeue(batch);
      return;
    }

    analysisInProgress = true;
    try {
      const result = await triage.run(false, batch.window);
      logger.info("triage.batch", {
        batch_id: batch.batch_id,
        lines: batch.entries.length,
        incident_id: result.record.id,
        created: result.created,
      });
    } catch (error) {
      logStream.requeue(batch);
      logger.error("triage.batch_failed", {
        batch_id: batch.batch_id,
        error: error instanceof Error ? error.message : String(error),
      });
    } finally {
      analysisInProgress = false;
    }
  } finally {
    logTickInProgress = false;
  }
};

const server = serve(
  {
    fetch: app.fetch,
    hostname: CONFIG.HOST,
    port: CONFIG.PORT,
  },
  (info) => {
    logger.info("server.started", {
      host: CONFIG.HOST,
      port: info.port,
      environment: CONFIG.NODE_ENV,
      llm_mode: CONFIG.LLM_MODE,
      llm_base_url: llmBaseUrl,
      auth_required: CONFIG.API_AUTH_TOKEN.length > 0,
    });
  },
);

const logTimer = setInterval(() => {
  void tickLogs();
}, CONFIG.LOG_READ_INTERVAL_MS);

void tickLogs();

let shuttingDown = false;

const shutdown = (signal: string): void => {
  if (shuttingDown) {
    return;
  }
  shuttingDown = true;

  logger.info("server.shutdown", { signal });
  clearInterval(logTimer);

  const forceExit = setTimeout(() => {
    logger.error("server.shutdown_timeout");
    process.exit(1);
  }, 10_000);
  forceExit.unref();

  server.close((error) => {
    if (error) {
      logger.error("server.close_failed", { error: error.message });
    }

    try {
      repository.close();
    } catch (closeError) {
      logger.error("database.close_failed", {
        error:
          closeError instanceof Error
            ? closeError.message
            : String(closeError),
      });
    }

    clearTimeout(forceExit);
    process.exit(error ? 1 : 0);
  });
};

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("unhandledRejection", (reason) => {
  logger.error("process.unhandled_rejection", {
    error: reason instanceof Error ? reason.message : String(reason),
  });
});
