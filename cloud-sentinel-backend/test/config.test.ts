import { describe, expect, it } from "vitest";
import { loadConfig } from "../src/config.js";

describe("loadConfig", () => {
  it("applies development defaults", () => {
    const config = loadConfig({});

    expect(config.NODE_ENV).toBe("development");
    expect(config.PORT).toBe(8501);
    expect(config.LLM_MODE).toBe("mock");
    expect(config.CORS_ORIGINS).toEqual([]);
    expect(config.SLIDING_WINDOW_LINES).toBe(25);
    expect(config.TAIL_BYTES).toBe(16_384);
    expect(config.IMDS_ENABLED).toBe(true);
  });

  it("splits CORS origins and removes spaces", () => {
    const config = loadConfig({
      CORS_ORIGINS: "https://a.example, https://b.example ,",
    });

    expect(config.CORS_ORIGINS).toEqual([
      "https://a.example",
      "https://b.example",
    ]);
  });

  it("requires a base URL in remote mode", () => {
    expect(() => loadConfig({ LLM_MODE: "remote" })).toThrow();
  });

  it("requires an API key in remote mode", () => {
    expect(() =>
      loadConfig({
        LLM_MODE: "remote",
        LLM_BASE_URL: "https://unit.trycloudflare.com",
      }),
    ).toThrow();
  });

  it("normalizes the remote base URL", () => {
    const config = loadConfig({
      LLM_MODE: "remote",
      LLM_BASE_URL: "https://unit.trycloudflare.com///",
      LLM_API_KEY: "12345678",
    });

    expect(config.LLM_BASE_URL).toBe("https://unit.trycloudflare.com");
  });

  it("requires a strong API token in production", () => {
    expect(() =>
      loadConfig({ NODE_ENV: "production", API_AUTH_TOKEN: "short" }),
    ).toThrow();
  });

  it("accepts a strong API token in production", () => {
    const config = loadConfig({
      NODE_ENV: "production",
      API_AUTH_TOKEN: "0123456789abcdef",
    });

    expect(config.API_AUTH_TOKEN).toBe("0123456789abcdef");
  });

  it("rejects an invalid port", () => {
    expect(() => loadConfig({ PORT: "70000" })).toThrow();
  });

  it("rejects an invalid webhook URL", () => {
    expect(() => loadConfig({ WEBHOOK_URL: "not-a-url" })).toThrow();
  });

  it("parses the IMDS switch", () => {
    expect(loadConfig({ IMDS_ENABLED: "false" }).IMDS_ENABLED).toBe(false);
    expect(loadConfig({ IMDS_ENABLED: "true" }).IMDS_ENABLED).toBe(true);
  });
});
