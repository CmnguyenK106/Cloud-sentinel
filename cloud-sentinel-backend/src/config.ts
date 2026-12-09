import dotenv from "dotenv";
import { z } from "zod";

const RawConfigSchema = z
  .object({
    NODE_ENV: z.enum(["development", "production", "test"]).default("development"),
    HOST: z.string().min(1).default("0.0.0.0"),
    PORT: z.coerce.number().int().min(1).max(65535).default(8501),
    LOG_LEVEL: z.enum(["debug", "info", "warn", "error"]).default("info"),

    AUTH_LOG_PATH: z.string().min(1).default("./mock_logs/auth.log"),
    ACCESS_LOG_PATH: z.string().min(1).default("./mock_logs/access.log"),
    DB_PATH: z.string().min(1).default("./sentinel_local.db"),
    SLIDING_WINDOW_LINES: z.coerce.number().int().min(1).max(500).default(50),
    TAIL_BYTES: z.coerce.number().int().min(1024).max(1_048_576).default(16_384),
    POLL_INTERVAL_MS: z.coerce.number().int().min(1_000).max(86_400_000).default(60_000),
    RETENTION_DAYS: z.coerce.number().int().min(1).max(3_650).default(30),

    LOG_READ_INTERVAL_MS: z.coerce.number().int().min(250).max(60_000).default(1_000),
    BATCH_MAX_LINES: z.coerce.number().int().min(1).max(500).default(40),
    BATCH_MAX_WAIT_MS: z.coerce.number().int().min(1_000).max(300_000).default(10_000),
    ANALYSIS_MIN_INTERVAL_MS: z.coerce.number().int().min(1_000).max(3_600_000).default(30_000),
    LIVE_LOG_LINES: z.coerce.number().int().min(50).max(5_000).default(300),
    LOG_START_AT: z.enum(["end", "beginning"]).default("end"),
    LOG_NODE_URL: z
      .preprocess(
        (value) => (value === "" ? undefined : value),
        z.string().url().optional(),
      ),
    LOG_NODE_TOKEN: z.string().default(""),

    LLM_MODE: z.enum(["mock", "remote"]).default("mock"),
    LLM_BASE_URL: z.string().url().optional(),
    LLM_CHAT_PATH: z.string().regex(/^\//).default("/v1/chat/completions"),
    LLM_MODELS_PATH: z.string().regex(/^\//).default("/v1/models"),
    LLM_MODEL: z.string().min(1).default("deepseek-flash"),
    LLM_API_KEY: z.string().default(""),
    LLM_RESPONSE_FORMAT: z
      .enum(["json_schema", "json_object"])
      .default("json_schema"),
    LLM_THINKING: z
      .enum(["default", "enabled", "disabled"])
      .default("default"),
    LLM_REASONING_EFFORT: z
      .enum(["default", "low", "high", "max"])
      .default("default"),
    LLM_MAX_TOKENS: z.coerce.number().int().min(128).max(8_192).default(512),
    LLM_TIMEOUT_MS: z.coerce.number().int().min(1_000).max(600_000).default(120_000),
    LLM_MAX_RETRIES: z.coerce.number().int().min(0).max(5).default(2),

    API_AUTH_TOKEN: z.string().default(""),
    CORS_ORIGINS: z.string().default(""),
    WEBHOOK_URL: z.string().optional().default(""),
    WEBHOOK_FORMAT: z.enum(["discord", "slack"]).default("discord"),

    CLOUD_PROVIDER: z.enum(["aws", "oci", "local"]).default("oci"),
    IMDS_ENABLED: z
      .string()
      .default("true")
      .transform((value) => value.toLowerCase() === "true"),
    OCI_INSTANCE_ID: z.string().optional().default(""),
    OCI_SHAPE: z.string().optional().default(""),
    OCI_AD: z.string().optional().default(""),
  })
  .superRefine((env, ctx) => {
    if (env.LLM_MODE === "remote") {
      if (!env.LLM_BASE_URL) {
        ctx.addIssue({
          code: "custom",
          path: ["LLM_BASE_URL"],
          message: "LLM_BASE_URL is required when LLM_MODE=remote",
        });
      }
      if (env.LLM_API_KEY.length < 8) {
        ctx.addIssue({
          code: "custom",
          path: ["LLM_API_KEY"],
          message: "LLM_API_KEY must have at least 8 characters in remote mode",
        });
      }
    }

    if (env.NODE_ENV === "production" && env.API_AUTH_TOKEN.length < 16) {
      ctx.addIssue({
        code: "custom",
        path: ["API_AUTH_TOKEN"],
        message: "API_AUTH_TOKEN must have at least 16 characters in production",
      });
    }

    if (env.WEBHOOK_URL) {
      const result = z.string().url().safeParse(env.WEBHOOK_URL);
      if (!result.success) {
        ctx.addIssue({
          code: "custom",
          path: ["WEBHOOK_URL"],
          message: "WEBHOOK_URL must be a valid URL",
        });
      }
    }
  });

export type AppConfig = Omit<z.infer<typeof RawConfigSchema>, "CORS_ORIGINS"> & {
  CORS_ORIGINS: string[];
};

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const parsed = RawConfigSchema.parse(env);

  return {
    ...parsed,
    LLM_BASE_URL: parsed.LLM_BASE_URL?.replace(/\/+$/, ""),
    CORS_ORIGINS: parsed.CORS_ORIGINS.split(",")
      .map((origin) => origin.trim())
      .filter(Boolean),
  };
}

if (!process.env.VITEST && process.env.NODE_ENV !== "test") {
  dotenv.config({ path: process.env.ENV_FILE || ".env.local" });
}

export const CONFIG = loadConfig();
