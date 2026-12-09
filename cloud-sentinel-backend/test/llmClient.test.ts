import { describe, expect, it, vi } from "vitest";
import {
  createHttpLlmClient,
  createLlmStatusChecker,
  LlmRequestError,
} from "../src/llmClient.js";
import { silentLogger } from "../src/logger.js";
import type { TriageEvaluation } from "../src/schema.js";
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

function completion(content: unknown): Response {
  return new Response(
    JSON.stringify({
      choices: [{ message: { content: JSON.stringify(content) } }],
    }),
    {
      status: 200,
      headers: { "Content-Type": "application/json" },
    },
  );
}

function options(overrides: {
  fetchImpl: typeof fetch;
  maxRetries?: number;
  sleepImpl?: (milliseconds: number) => Promise<void>;
  apiKey?: string;
}) {
  return {
    baseUrl: "https://unit.trycloudflare.com/",
    apiKey: overrides.apiKey ?? "secret-key",
    model: "drawais/Qwen3.5-9B-AWQ-INT4",
    timeoutMs: 1_000,
    maxRetries: overrides.maxRetries ?? 2,
    logger: silentLogger,
    fetchImpl: overrides.fetchImpl,
    sleepImpl: overrides.sleepImpl ?? (async () => undefined),
  };
}

describe("createHttpLlmClient", () => {
  it("sends an authenticated JSON-schema request", async () => {
    const fetchImpl = vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body)) as {
        model: string;
        response_format: { json_schema: { schema: unknown } };
        messages: Array<{ role: string; content: string }>;
      };
      const headers = init?.headers as Record<string, string>;

      expect(headers.Authorization).toBe("Bearer secret-key");
      expect(body.model).toBe("drawais/Qwen3.5-9B-AWQ-INT4");
      expect(body.response_format.json_schema.schema).toBeTypeOf("object");
      expect(body.messages[0]?.role).toBe("system");
      expect(body.messages[1]?.content).toContain("auth.log");

      return completion(evaluation);
    });

    const client = createHttpLlmClient(
      options({ fetchImpl: fetchImpl as unknown as typeof fetch }),
    );

    await expect(
      client.evaluate({ telemetry, logs: "auth.log" }),
    ).resolves.toEqual(evaluation);
    expect(fetchImpl).toHaveBeenCalledOnce();
  });

  it("supports DeepSeek JSON object mode and a custom chat path", async () => {
    const fetchImpl = vi.fn(
      async (input: string | URL | Request, init?: RequestInit) => {
        expect(String(input)).toBe(
          "https://api.deepseek.com/chat/completions",
        );
        const body = JSON.parse(String(init?.body)) as {
          response_format: { type: string };
          thinking: { type: string };
          reasoning_effort: string;
          max_tokens: number;
          messages: Array<{ role: string; content: string }>;
        };
        expect(body.response_format.type).toBe("json_object");
        expect(body.thinking.type).toBe("enabled");
        expect(body.reasoning_effort).toBe("high");
        expect(body.max_tokens).toBe(2_048);
        expect(body.messages[0]?.content).toContain("Example JSON");
        return completion(evaluation);
      },
    );

    const client = createHttpLlmClient({
      baseUrl: "https://api.deepseek.com",
      apiKey: "deepseek-key",
      model: "deepseek-flash",
      chatPath: "/chat/completions",
      responseFormat: "json_object",
      thinking: "enabled",
      reasoningEffort: "high",
      timeoutMs: 1_000,
      maxRetries: 0,
      logger: silentLogger,
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });

    await expect(client.evaluate({ telemetry, logs: "logs" })).resolves.toEqual(
      evaluation,
    );
  });

  it("retries a server error", async () => {
    const fetchImpl = vi
      .fn()
      .mockResolvedValueOnce(new Response("unavailable", { status: 503 }))
      .mockResolvedValueOnce(completion(evaluation));
    const sleepImpl = vi.fn(async () => undefined);

    const client = createHttpLlmClient(
      options({
        fetchImpl: fetchImpl as unknown as typeof fetch,
        sleepImpl,
      }),
    );

    await expect(client.evaluate({ telemetry, logs: "logs" })).resolves.toEqual(
      evaluation,
    );
    expect(fetchImpl).toHaveBeenCalledTimes(2);
    expect(sleepImpl).toHaveBeenCalledWith(250);
  });

  it("retries a network error", async () => {
    const fetchImpl = vi
      .fn()
      .mockRejectedValueOnce(new Error("socket closed"))
      .mockResolvedValueOnce(completion(evaluation));

    const client = createHttpLlmClient(
      options({ fetchImpl: fetchImpl as unknown as typeof fetch }),
    );

    await expect(client.evaluate({ telemetry, logs: "logs" })).resolves.toEqual(
      evaluation,
    );
    expect(fetchImpl).toHaveBeenCalledTimes(2);
  });

  it("does not retry a client error", async () => {
    const fetchImpl = vi.fn(async () => new Response("bad request", { status: 400 }));

    const client = createHttpLlmClient(
      options({ fetchImpl: fetchImpl as unknown as typeof fetch }),
    );

    await expect(
      client.evaluate({ telemetry, logs: "logs" }),
    ).rejects.toBeInstanceOf(LlmRequestError);
    expect(fetchImpl).toHaveBeenCalledOnce();
  });

  it("does not retry an invalid schema", async () => {
    const fetchImpl = vi.fn(async () =>
      completion({ threat_category: "MALWARE" }),
    );

    const client = createHttpLlmClient(
      options({ fetchImpl: fetchImpl as unknown as typeof fetch }),
    );

    await expect(
      client.evaluate({ telemetry, logs: "logs" }),
    ).rejects.toBeInstanceOf(LlmRequestError);
    expect(fetchImpl).toHaveBeenCalledOnce();
  });

  it("rejects an empty completion", async () => {
    const fetchImpl = vi.fn(async () =>
      new Response(JSON.stringify({ choices: [] }), { status: 200 }),
    );

    const client = createHttpLlmClient(
      options({ fetchImpl: fetchImpl as unknown as typeof fetch }),
    );

    await expect(
      client.evaluate({ telemetry, logs: "logs" }),
    ).rejects.toBeInstanceOf(LlmRequestError);
  });

  it("omits the authorization header when the key is empty", async () => {
    const fetchImpl = vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
      const headers = init?.headers as Record<string, string>;
      expect(headers.Authorization).toBeUndefined();
      return completion(evaluation);
    });

    const client = createHttpLlmClient(
      options({
        fetchImpl: fetchImpl as unknown as typeof fetch,
        apiKey: "",
      }),
    );

    await expect(client.evaluate({ telemetry, logs: "logs" })).resolves.toEqual(
      evaluation,
    );
  });
});

describe("createLlmStatusChecker", () => {
  it("reports a reachable model endpoint", async () => {
    const fetchImpl = vi.fn(
      async (_input: string | URL | Request, init?: RequestInit) => {
        const headers = init?.headers as Record<string, string>;
        expect(headers.Authorization).toBe("Bearer secret-key");
        return new Response(
          JSON.stringify({ data: [{ id: "drawais/Qwen3.5-9B-AWQ-INT4" }] }),
          {
            status: 200,
            headers: { "Content-Type": "application/json" },
          },
        );
      },
    );

    const check = createLlmStatusChecker({
      baseUrl: "https://unit.trycloudflare.com/",
      apiKey: "secret-key",
      model: "drawais/Qwen3.5-9B-AWQ-INT4",
      timeoutMs: 1_000,
      cacheTtlMs: 0,
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });

    const status = await check();

    expect(status.reachable).toBe(true);
    expect(status.base_url_host).toBe("unit.trycloudflare.com");
    expect(status.model).toBe("drawais/Qwen3.5-9B-AWQ-INT4");
    expect(status.latency_ms).toBeGreaterThanOrEqual(0);
    expect(fetchImpl).toHaveBeenCalledOnce();
  });

  it("uses the configured models path", async () => {
    const fetchImpl = vi.fn(
      async (input: string | URL | Request) => {
        expect(String(input)).toBe("https://api.deepseek.com/models");
        return new Response(
          JSON.stringify({ data: [{ id: "deepseek-flash" }] }),
          {
            status: 200,
            headers: { "Content-Type": "application/json" },
          },
        );
      },
    );

    const check = createLlmStatusChecker({
      baseUrl: "https://api.deepseek.com",
      apiKey: "deepseek-key",
      model: "deepseek-flash",
      modelsPath: "/models",
      cacheTtlMs: 0,
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });

    await expect(check()).resolves.toMatchObject({
      reachable: true,
      model: "deepseek-flash",
    });
  });

  it("reports an unreachable endpoint", async () => {
    const fetchImpl = vi.fn(
      async () => new Response("no", { status: 503 }),
    );

    const check = createLlmStatusChecker({
      baseUrl: "https://unit.trycloudflare.com",
      apiKey: "",
      model: "test-model",
      timeoutMs: 1_000,
      cacheTtlMs: 0,
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });

    const status = await check();

    expect(status.reachable).toBe(false);
    expect(status.error).toBe("HTTP 503");
  });

  it("caches the status result", async () => {
    const fetchImpl = vi.fn(
      async () =>
        new Response(JSON.stringify({ data: [{ id: "test-model" }] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    );

    const check = createLlmStatusChecker({
      baseUrl: "https://unit.trycloudflare.com",
      apiKey: "",
      model: "test-model",
      cacheTtlMs: 10_000,
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });

    await check();
    await check();

    expect(fetchImpl).toHaveBeenCalledOnce();
  });
});
