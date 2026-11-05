import { describe, expect, it, vi } from "vitest";
import { silentLogger } from "../src/logger.js";
import type { IncidentRecord } from "../src/schema.js";
import { createWebhookNotifier } from "../src/webhook.js";

const highIncident: IncidentRecord = {
  id: 7,
  timestamp: "2026-10-23T10:00:00.000Z",
  window_hash: "hash",
  threat_category: "BRUTE_FORCE",
  severity: "HIGH",
  summary: "Repeated failed SSH logins.",
  iocs: [],
  recommended_mitigation: [],
  latency_ms: 123,
  raw_sanitized_logs: "logs",
};

describe("createWebhookNotifier", () => {
  it("sends a Discord payload for a HIGH incident", async () => {
    const fetchImpl = vi.fn(
      async (_input: string | URL | Request, _init?: RequestInit) =>
        new Response(null, { status: 204 }),
    );
    const notify = createWebhookNotifier({
      url: "https://discord.example/webhook",
      format: "discord",
      logger: silentLogger,
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });

    await notify(highIncident);

    expect(fetchImpl).toHaveBeenCalledOnce();
    const body = JSON.parse(
      String((fetchImpl.mock.calls[0]?.[1] as RequestInit).body),
    ) as { content: string };
    expect(body.content).toContain("[HIGH] BRUTE_FORCE");
  });

  it("sends a Slack payload for a CRITICAL incident", async () => {
    const fetchImpl = vi.fn(
      async (_input: string | URL | Request, _init?: RequestInit) =>
        new Response(null, { status: 204 }),
    );
    const notify = createWebhookNotifier({
      url: "https://hooks.slack.example/webhook",
      format: "slack",
      logger: silentLogger,
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });

    await notify({ ...highIncident, severity: "CRITICAL", id: 8 });

    const body = JSON.parse(
      String((fetchImpl.mock.calls[0]?.[1] as RequestInit).body),
    ) as { text: string };
    expect(body.text).toContain("[CRITICAL] BRUTE_FORCE");
  });

  it("does not send a LOW incident", async () => {
    const fetchImpl = vi.fn(
      async (_input: string | URL | Request, _init?: RequestInit) =>
        new Response(null, { status: 204 }),
    );
    const notify = createWebhookNotifier({
      url: "https://discord.example/webhook",
      format: "discord",
      logger: silentLogger,
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });

    await notify({ ...highIncident, severity: "LOW" });

    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("throws on a failed webhook response", async () => {
    const fetchImpl = vi.fn(
      async (_input: string | URL | Request, _init?: RequestInit) =>
        new Response("no", { status: 500 }),
    );
    const notify = createWebhookNotifier({
      url: "https://discord.example/webhook",
      format: "discord",
      logger: silentLogger,
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });

    await expect(notify(highIncident)).rejects.toThrow("Webhook HTTP 500");
  });

  it("is a no-op without a URL", async () => {
    const fetchImpl = vi.fn();
    const notify = createWebhookNotifier({
      url: "",
      format: "discord",
      logger: silentLogger,
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });

    await notify(highIncident);

    expect(fetchImpl).not.toHaveBeenCalled();
  });
});
