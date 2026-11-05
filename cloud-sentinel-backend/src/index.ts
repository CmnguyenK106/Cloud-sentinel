import { serve } from "@hono/node-server";
import { createApp } from "./app.js";
import { CONFIG } from "./config.js";
import { EventBus } from "./events.js";
import {
  createHttpLlmClient,
  createLlmStatusChecker,
} from "./llmClient.js";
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
  timeoutMs: CONFIG.LLM_TIMEOUT_MS,
  maxRetries: CONFIG.LLM_MAX_RETRIES,
  logger,
});

const getLlmStatus = createLlmStatusChecker({
  baseUrl: llmBaseUrl,
  apiKey: CONFIG.LLM_API_KEY,
  model: CONFIG.LLM_MODEL,
  timeoutMs: 5_000,
  cacheTtlMs: 15_000,
});

const events = new EventBus<IncidentRecord>();

const notifyWebhook = createWebhookNotifier({
  url: CONFIG.WEBHOOK_URL,
  format: CONFIG.WEBHOOK_FORMAT,
  logger,
});

const getTelemetry = () =>
  collectHostTelemetry({
    environment: CONFIG.NODE_ENV,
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
});

let pollInProgress = false;

const poll = async (): Promise<void> => {
  if (pollInProgress) {
    return;
  }

  pollInProgress = true;
  try {
    const result = await triage.run(false);
    if (!result.created) {
      logger.debug("triage.unchanged", {
        incident_id: result.record.id,
      });
    }
  } catch (error) {
    logger.error("triage.poll_failed", {
      error: error instanceof Error ? error.message : String(error),
    });
  } finally {
    pollInProgress = false;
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

const pollTimer = setInterval(() => {
  void poll();
}, CONFIG.POLL_INTERVAL_MS);

void poll();

let shuttingDown = false;

const shutdown = (signal: string): void => {
  if (shuttingDown) {
    return;
  }
  shuttingDown = true;

  logger.info("server.shutdown", { signal });
  clearInterval(pollTimer);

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
