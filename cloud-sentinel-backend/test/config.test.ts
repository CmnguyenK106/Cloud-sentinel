import { describe, expect, it } from "vitest";
import { loadConfig } from "../src/config.js";

describe("loadConfig", () => {
  it("applies development defaults", () => {
    const config = loadConfig({});

    expect(config.NODE_ENV).toBe("development");
    expect(config.PORT).toBe(8501);
    expect(config.LLM_MODE).toBe("mock");
    expect(config.CORS_ORIGINS).toEqual([]);
    expect(config.SLIDING_WINDOW_LINES).toBe(50);
    expect(config.TAIL_BYTES).toBe(16_384);
    expect(config.LOG_READ_INTERVAL_MS).toBe(1_000);
    expect(config.BATCH_MAX_LINES).toBe(40);
    expect(config.BATCH_MAX_WAIT_MS).toBe(10_000);
    expect(config.ANALYSIS_MIN_INTERVAL_MS).toBe(30_000);
    expect(config.LOG_START_AT).toBe("end");
    expect(config.LLM_CHAT_PATH).toBe("/v1/chat/completions");
    expect(config.LLM_MODELS_PATH).toBe("/v1/models");
    expect(config.LLM_RESPONSE_FORMAT).toBe("json_schema");
    expect(config.LLM_THINKING).toBe("default");
    expect(config.LLM_REASONING_EFFORT).toBe("default");
    expect(config.LLM_MAX_TOKENS).toBe(512);
    expect(config.CLOUD_PROVIDER).toBe("oci");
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

  it("accepts DeepSeek settings and an empty log node URL", () => {
    const config = loadConfig({
      LLM_MODE: "remote",
      LLM_BASE_URL: "https://api.deepseek.com",
      LLM_API_KEY: "12345678",
      LLM_CHAT_PATH: "/chat/completions",
      LLM_MODELS_PATH: "/models",
      LLM_MODEL: "deepseek-flash",
      LLM_RESPONSE_FORMAT: "json_object",
      LLM_THINKING: "disabled",
      CLOUD_PROVIDER: "aws",
      LOG_NODE_URL: "",
    });

    expect(config.LLM_CHAT_PATH).toBe("/chat/completions");
    expect(config.LLM_MODELS_PATH).toBe("/models");
    expect(config.LLM_RESPONSE_FORMAT).toBe("json_object");
    expect(config.LLM_THINKING).toBe("disabled");
    expect(config.CLOUD_PROVIDER).toBe("aws");
    expect(config.LOG_NODE_URL).toBeUndefined();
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
