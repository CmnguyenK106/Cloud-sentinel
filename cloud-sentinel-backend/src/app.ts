import crypto from "node:crypto";
import { serveStatic } from "@hono/node-server/serve-static";
import { Hono } from "hono";
import { cors } from "hono/cors";
import { secureHeaders } from "hono/secure-headers";
import { streamSSE } from "hono/streaming";
import { z } from "zod";
import { createAuthService } from "./auth.js";
import type { AppConfig } from "./config.js";
import type { EventBus } from "./events.js";
import type { LlmStatus } from "./llmClient.js";
import type { Logger } from "./logger.js";
import { createRateLimiter } from "./rateLimit.js";
import { SeveritySchema, type IncidentRecord } from "./schema.js";
import type { IncidentRepository } from "./schema.db.js";
import type { HostTelemetry } from "./telemetry.js";
import type { TriageService } from "./triage.js";

const SessionBodySchema = z.object({
  token: z.string().min(1).max(1_024),
});

const IncidentsQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(200).default(25),
  severity: SeveritySchema.optional(),
  search: z.string().trim().max(200).optional(),
});

export interface AppDependencies {
  config: AppConfig;
  repository: IncidentRepository;
  triage: TriageService;
  getTelemetry: () => Promise<HostTelemetry>;
  logger: Logger;
  events: EventBus<IncidentRecord>;
  getLlmStatus?: () => Promise<LlmStatus>;
  startedAt?: number;
}

function flattenForensics(incidents: IncidentRecord[]) {
  return incidents.flatMap((incident) =>
    incident.iocs.map((ioc) => ({
      incident_id: incident.id,
      timestamp: incident.timestamp,
      severity: incident.severity,
      category: incident.threat_category,
      ...ioc,
    })),
  );
}

export function createApp(dependencies: AppDependencies): Hono {
  const {
    config,
    repository,
    triage,
    getTelemetry,
    logger,
    events,
    getLlmStatus,
  } = dependencies;
  const startedAt = dependencies.startedAt ?? Date.now();

  const auth = createAuthService({
    token: config.API_AUTH_TOKEN,
    secureCookies: config.NODE_ENV === "production",
  });

  const loginLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 10,
    keyPrefix: "login",
  });

  const triggerLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 6,
    keyPrefix: "trigger",
  });

  const app = new Hono();

  app.use("*", secureHeaders());
  app.use("*", async (context, next) => {
    const requestId = crypto.randomUUID();
    const started = performance.now();
    context.header("X-Request-ID", requestId);

    await next();

    logger.info("http.request", {
      request_id: requestId,
      method: context.req.method,
      path: context.req.path,
      status: context.res.status,
      duration_ms: Math.round(performance.now() - started),
    });
  });

  if (config.CORS_ORIGINS.length > 0) {
    app.use(
      "/api/*",
      cors({
        origin: (origin) =>
          config.CORS_ORIGINS.includes(origin) ? origin : null,
        credentials: true,
      }),
    );
  }

  app.get("/api", (context) =>
    context.json({
      service: "cloud-sentinel",
      status: "ok",
      auth_required: auth.isEnabled(),
    }),
  );

  app.get("/healthz", (context) =>
    context.json({
      status: "ok",
      service: "cloud-sentinel",
      uptime_s: Math.round((Date.now() - startedAt) / 1_000),
    }),
  );

  app.get("/readyz", (context) => {
    let databaseOk = true;
    try {
      repository.count();
    } catch {
      databaseOk = false;
    }

    return context.json(
      {
        status: databaseOk ? "ok" : "degraded",
        database: databaseOk,
        llm_configured: Boolean(config.LLM_BASE_URL),
        auth_required: auth.isEnabled(),
      },
      databaseOk ? 200 : 503,
    );
  });

  app.get("/api/llm/status", auth.middleware, async (context) => {
    if (!getLlmStatus) {
      return context.json(
        {
          reachable: false,
          base_url_host: "not-configured",
          model: config.LLM_MODEL,
          latency_ms: 0,
          checked_at: new Date().toISOString(),
          error: "LLM status checker is not configured",
        },
        503,
      );
    }

    try {
      return context.json(await getLlmStatus());
    } catch (error) {
      return context.json(
        {
          reachable: false,
          base_url_host: "unknown",
          model: config.LLM_MODEL,
          latency_ms: 0,
          checked_at: new Date().toISOString(),
          error: error instanceof Error ? error.message : String(error),
        },
        503,
      );
    }
  });

  app.post("/api/session", loginLimiter, async (context) => {
    const payload = await context.req.json().catch(() => null);
    const parsed = SessionBodySchema.safeParse(payload);
    if (!parsed.success) {
      return context.json({ error: "invalid_request" }, 400);
    }

    if (!auth.isEnabled()) {
      return context.json({ status: "ok", auth_required: false });
    }

    if (!auth.login(context, parsed.data.token)) {
      return context.json({ error: "invalid_token" }, 401);
    }

    return context.json({ status: "ok", auth_required: true });
  });

  app.delete("/api/session", (context) => {
    auth.logout(context);
    return context.json({ status: "ok" });
  });

  app.get("/api/dashboard", auth.middleware, async (context) => {
    const [telemetry, incidents] = await Promise.all([
      getTelemetry(),
      Promise.resolve(repository.getRecent(25)),
    ]);

    return context.json({
      telemetry,
      incidents,
      forensics: flattenForensics(incidents),
      auth_required: auth.isEnabled(),
      server_time: new Date().toISOString(),
    });
  });

  app.get("/api/incidents", auth.middleware, (context) => {
    const parsed = IncidentsQuerySchema.safeParse({
      limit: context.req.query("limit"),
      severity: context.req.query("severity") || undefined,
      search: context.req.query("search") || undefined,
    });

    if (!parsed.success) {
      return context.json(
        { error: "invalid_query", details: parsed.error.flatten() },
        400,
      );
    }

    const { limit, severity, search } = parsed.data;
    const needle = search?.toLowerCase();
    const incidents = repository.getRecent(200).filter((incident) => {
      if (severity && incident.severity !== severity) {
        return false;
      }
      if (!needle) {
        return true;
      }

      const haystack = [
        incident.summary,
        incident.threat_category,
        ...incident.iocs.flatMap((ioc) => [
          ioc.source_ip,
          ioc.target_account,
          ioc.queried_path,
        ]),
        ...incident.recommended_mitigation,
      ]
        .join(" ")
        .toLowerCase();

      return haystack.includes(needle);
    });

    return context.json({
      incidents: incidents.slice(0, limit),
      count: Math.min(incidents.length, limit),
    });
  });

  app.post(
    "/api/triage/trigger",
    auth.middleware,
    triggerLimiter,
    async (context) => {
      try {
        const result = await triage.run(true);
        return context.json({
          status: "ok",
          deduplicated: result.deduplicated,
          created: result.created,
          incident: result.record,
        });
      } catch (error) {
        logger.error("triage.trigger_failed", {
          error: error instanceof Error ? error.message : String(error),
        });
        return context.json({ status: "error", message: "triage failed" }, 502);
      }
    },
  );

  app.get("/api/stream", auth.middleware, (context) => {
    context.header("Cache-Control", "no-cache");
    context.header("X-Accel-Buffering", "no");

    return streamSSE(context, async (stream) => {
      let closed = false;
      let unsubscribe = (): void => undefined;

      const send = (event: string, data: unknown, id?: number): void => {
        if (closed) {
          return;
        }

        void stream
          .writeSSE({
            event,
            data: JSON.stringify(data),
            ...(id === undefined ? {} : { id: String(id) }),
          })
          .catch(() => {
            closed = true;
          });
      };

      unsubscribe = events.subscribe((record) => {
        send("new_incident", record, record.id);
      });

      stream.onAbort(() => {
        closed = true;
        unsubscribe();
      });

      send("connected", {
        status: "ok",
        server_time: new Date().toISOString(),
      });

      while (!closed) {
        await stream.sleep(15_000);
        if (closed) {
          break;
        }
        try {
          await stream.writeSSE({
            event: "heartbeat",
            data: JSON.stringify({ time: new Date().toISOString() }),
          });
        } catch {
          closed = true;
        }
      }

      unsubscribe();
    });
  });

  app.use("/*", serveStatic({ root: "./public" }));

  app.onError((error, context) => {
    logger.error("http.error", {
      method: context.req.method,
      path: context.req.path,
      error: error instanceof Error ? error.message : String(error),
    });
    return context.json({ error: "internal_error" }, 500);
  });

  app.notFound((context) => context.json({ error: "not_found" }, 404));

  return app;
}
