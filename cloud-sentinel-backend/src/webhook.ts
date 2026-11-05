import type { Logger } from "./logger.js";
import type { IncidentRecord } from "./schema.js";

export type WebhookFormat = "discord" | "slack";

export interface WebhookOptions {
  url: string;
  format: WebhookFormat;
  logger: Logger;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export type WebhookNotifier = (record: IncidentRecord) => Promise<void>;

export function isAlertSeverity(record: IncidentRecord): boolean {
  return record.severity === "HIGH" || record.severity === "CRITICAL";
}

export function createWebhookNotifier(
  options: WebhookOptions,
): WebhookNotifier {
  const timeoutMs = options.timeoutMs ?? 5_000;
  const fetchImpl = options.fetchImpl ?? fetch;

  if (!options.url) {
    return async () => undefined;
  }

  return async (record: IncidentRecord): Promise<void> => {
    if (!isAlertSeverity(record)) {
      return;
    }

    const text = `[${record.severity}] ${record.threat_category} (#${record.id})\n${record.summary}\nLatency: ${record.latency_ms}ms`;
    const payload =
      options.format === "slack" ? { text } : { content: text };

    const response = await fetchImpl(options.url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (!response.ok) {
      throw new Error(`Webhook HTTP ${response.status}`);
    }

    options.logger.info("webhook.sent", {
      incident_id: record.id,
      severity: record.severity,
      format: options.format,
    });
  };
}
