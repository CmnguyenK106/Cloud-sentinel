import { describe, expect, it, vi } from "vitest";
import { createLogNodeClient } from "../src/logNodeClient.js";
import { silentLogger } from "../src/logger.js";

function response(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("createLogNodeClient", () => {
  it("reads node status", async () => {
    const fetchImpl = vi.fn(
      async (_input: string | URL | Request, init?: RequestInit) => {
        const headers = init?.headers as Record<string, string>;
        expect(headers.Authorization).toBe("Bearer node-token");
        return response({
          paused: false,
          scenario: "mixed",
          lines_per_second: 3,
          lines_written: 100,
        });
      },
    );

    const client = createLogNodeClient({
      baseUrl: "http://127.0.0.1:9100",
      token: "node-token",
      logger: silentLogger,
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });

    const status = await client.status();

    expect(status.reachable).toBe(true);
    expect(status.scenario).toBe("mixed");
    expect(status.lines_per_second).toBe(3);
  });

  it("reports an unreachable node", async () => {
    const fetchImpl = vi.fn(async () => response({}, 503));

    const client = createLogNodeClient({
      baseUrl: "http://127.0.0.1:9100",
      logger: silentLogger,
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });

    await expect(client.status()).resolves.toMatchObject({
      reachable: false,
      error: "HTTP 503",
    });
  });

  it("sends scenario and pause controls", async () => {
    const fetchImpl = vi.fn(
      async (_input: string | URL | Request, init?: RequestInit) => {
        expect(init?.method).toBe("POST");
        return response({});
      },
    );
    const client = createLogNodeClient({
      baseUrl: "http://127.0.0.1:9100/",
      logger: silentLogger,
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });

    await client.setScenario("probe_scan");
    await client.setRate(4);
    await client.pause();
    await client.resume();

    expect(fetchImpl).toHaveBeenCalledTimes(4);
  });

  it("throws when a control request fails", async () => {
    const fetchImpl = vi.fn(async () => response({}, 500));
    const client = createLogNodeClient({
      baseUrl: "http://127.0.0.1:9100",
      logger: silentLogger,
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });

    await expect(client.pause()).rejects.toThrow("Log node HTTP 500");
  });
});
