import { ZodError } from "zod";
import type { Logger } from "./logger.js";
import {
  TriageEvaluationSchema,
  VLLM_JSON_SCHEMA,
  type TriageEvaluation,
} from "./schema.js";
import type { HostTelemetry } from "./telemetry.js";

const STATIC_SYSTEM_PROMPT = `You are Cloud Sentinel, an autonomous SOC and SRE log triage engine.
Analyze the sanitized AUTH_LOG, ACCESS_LOG, and Host Telemetry.
Classification rules:
- Rapid failed SSH logins (Invalid user / Failed password) -> BRUTE_FORCE (HIGH or CRITICAL)
- Sensitive URI probing (/.env, /wp-login.php, /phpmyadmin, /actuator, /.git) -> PROBE_SCAN (MEDIUM or HIGH)
- Isolated authentication failure -> AUTH_FAILURE (LOW or MEDIUM)
- Routine GET / or /health 200 OK traffic -> BENIGN (LOW)
Return compact JSON that matches the enforced schema.`;

const JSON_OUTPUT_INSTRUCTIONS = `Return only one JSON object. Do not add markdown or text.
Use one of these threat categories: BRUTE_FORCE, PROBE_SCAN, AUTH_FAILURE, BENIGN.
Use one of these severities: LOW, MEDIUM, HIGH, CRITICAL.
Example JSON:
{"threat_category":"BRUTE_FORCE","severity":"HIGH","summary":"Repeated failed SSH logins from one source.","iocs":[{"source_ip":"185.220.101.45","target_account":"root","queried_path":"/"}],"recommended_mitigation":["Disable SSH password authentication."]}`;

const DEFAULT_TIMEOUT_MS = 120_000;
const DEFAULT_MAX_RETRIES = 2;
const MAX_BACKOFF_MS = 2_000;

export interface LlmEvaluateInput {
  telemetry: HostTelemetry;
  logs: string;
}

export interface LlmClient {
  evaluate(input: LlmEvaluateInput): Promise<TriageEvaluation>;
}

export interface HttpLlmClientOptions {
  baseUrl: string;
  apiKey: string;
  model: string;
  chatPath?: string;
  responseFormat?: "json_schema" | "json_object";
  thinking?: "default" | "enabled" | "disabled";
  reasoningEffort?: "default" | "low" | "high" | "max";
  maxTokens?: number;
  timeoutMs?: number;
  maxRetries?: number;
  logger: Logger;
  fetchImpl?: typeof fetch;
  sleepImpl?: (milliseconds: number) => Promise<void>;
}

export interface LlmStatus {
  reachable: boolean;
  base_url_host: string;
  model: string;
  latency_ms: number;
  checked_at: string;
  error?: string;
}

export interface LlmStatusCheckerOptions {
  baseUrl: string;
  apiKey: string;
  model: string;
  modelsPath?: string;
  timeoutMs?: number;
  cacheTtlMs?: number;
  fetchImpl?: typeof fetch;
}

export type LlmStatusChecker = () => Promise<LlmStatus>;

export function createLlmStatusChecker(
  options: LlmStatusCheckerOptions,
): LlmStatusChecker {
  const baseUrl = options.baseUrl.replace(/\/+$/, "");
  const timeoutMs = options.timeoutMs ?? 5_000;
  const cacheTtlMs = options.cacheTtlMs ?? 15_000;
  const fetchImpl = options.fetchImpl ?? fetch;
  const modelsPath = options.modelsPath ?? "/v1/models";
  let host = "unknown";
  try {
    host = new URL(baseUrl).host;
  } catch {
    host = baseUrl;
  }

  let cached: LlmStatus | null = null;
  let cachedAt = 0;
  let inFlight: Promise<LlmStatus> | null = null;

  const check = async (): Promise<LlmStatus> => {
    const started = performance.now();

    try {
      const headers: Record<string, string> = {
        Accept: "application/json",
      };
      if (options.apiKey) {
        headers.Authorization = `Bearer ${options.apiKey}`;
      }

      const response = await fetchImpl(`${baseUrl}${modelsPath}`, {
        headers,
        signal: AbortSignal.timeout(timeoutMs),
      });
      const latencyMs = Math.round(performance.now() - started);

      if (!response.ok) {
        return {
          reachable: false,
          base_url_host: host,
          model: options.model,
          latency_ms: latencyMs,
          checked_at: new Date().toISOString(),
          error: `HTTP ${response.status}`,
        };
      }

      const payload = (await response.json()) as {
        data?: Array<{ id?: string }>;
      };
      const models = payload.data ?? [];
      const model =
        models.find((item) => item.id === options.model)?.id ??
        models[0]?.id ??
        options.model;

      return {
        reachable: true,
        base_url_host: host,
        model,
        latency_ms: latencyMs,
        checked_at: new Date().toISOString(),
      };
    } catch (error) {
      return {
        reachable: false,
        base_url_host: host,
        model: options.model,
        latency_ms: Math.round(performance.now() - started),
        checked_at: new Date().toISOString(),
        error: error instanceof Error ? error.message : String(error),
      };
    }
  };

  return async (): Promise<LlmStatus> => {
    const now = Date.now();
    if (cached && now - cachedAt < cacheTtlMs) {
      return cached;
    }
    if (inFlight) {
      return inFlight;
    }

    const promise = check().then((status) => {
      cached = status;
      cachedAt = Date.now();
      return status;
    });
    inFlight = promise;

    try {
      return await promise;
    } finally {
      if (inFlight === promise) {
        inFlight = null;
      }
    }
  };
}

export class LlmRequestError extends Error {
  readonly retryable: boolean;
  readonly statusCode?: number;

  constructor(message: string, retryable: boolean, statusCode?: number) {
    super(message);
    this.name = "LlmRequestError";
    this.retryable = retryable;
    this.statusCode = statusCode;
  }
}

interface ChatCompletionResponse {
  choices?: Array<{
    message?: {
      content?: unknown;
    };
  }>;
}

function defaultSleep(milliseconds: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, milliseconds);
  });
}

function extractContent(value: unknown): string | null {
  if (typeof value === "string") {
    return value;
  }

  if (Array.isArray(value)) {
    const parts = value
      .map((part) => {
        if (
          part &&
          typeof part === "object" &&
          "text" in part &&
          typeof part.text === "string"
        ) {
          return part.text;
        }
        return "";
      })
      .join("");
    return parts.length > 0 ? parts : null;
  }

  return null;
}

function isRetryableError(error: unknown): boolean {
  if (error instanceof LlmRequestError) {
    return error.retryable;
  }
  if (error instanceof ZodError) {
    return false;
  }
  return true;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function createHttpLlmClient(options: HttpLlmClientOptions): LlmClient {
  const baseUrl = options.baseUrl.replace(/\/+$/, "");
  const chatPath = options.chatPath ?? "/v1/chat/completions";
  const endpoint = `${baseUrl}${chatPath}`;
  const responseFormat = options.responseFormat ?? "json_schema";
  const thinking = options.thinking ?? "default";
  const reasoningEffort = options.reasoningEffort ?? "default";
  const configuredMaxTokens = options.maxTokens ?? 512;
  const maxTokens =
    thinking === "disabled"
      ? configuredMaxTokens
      : Math.max(configuredMaxTokens, 2_048);
  const systemPrompt =
    responseFormat === "json_object"
      ? `${STATIC_SYSTEM_PROMPT}\n${JSON_OUTPUT_INSTRUCTIONS}`
      : STATIC_SYSTEM_PROMPT;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxRetries = options.maxRetries ?? DEFAULT_MAX_RETRIES;
  const fetchImpl = options.fetchImpl ?? fetch;
  const sleepImpl = options.sleepImpl ?? defaultSleep;

  const requestOnce = async (
    input: LlmEvaluateInput,
  ): Promise<TriageEvaluation> => {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json",
    };
    if (options.apiKey) {
      headers.Authorization = `Bearer ${options.apiKey}`;
    }

    const requestBody: Record<string, unknown> = {
      model: options.model,
      messages: [
        { role: "system", content: systemPrompt },
        {
          role: "user",
          content: `TELEMETRY: ${JSON.stringify(input.telemetry)}\n\n${input.logs}`,
        },
      ],
      temperature: 0,
      max_tokens: maxTokens,
      stream: false,
      response_format:
        responseFormat === "json_object"
          ? { type: "json_object" }
          : {
              type: "json_schema",
              json_schema: {
                name: "triage_schema",
                strict: true,
                schema: VLLM_JSON_SCHEMA,
              },
            },
    };

    if (thinking !== "default") {
      requestBody.thinking = { type: thinking };
    }

    if (reasoningEffort !== "default") {
      requestBody.reasoning_effort = reasoningEffort;
    }

    const response = await fetchImpl(endpoint, {
      method: "POST",
      headers,
      body: JSON.stringify(requestBody),
      signal: AbortSignal.timeout(timeoutMs),
    });

    const bodyText = await response.text();

    if (!response.ok) {
      const retryable = response.status === 429 || response.status >= 500;
      throw new LlmRequestError(
        `LLM HTTP ${response.status}: ${bodyText.slice(0, 500)}`,
        retryable,
        response.status,
      );
    }

    let payload: ChatCompletionResponse;
    try {
      payload = JSON.parse(bodyText) as ChatCompletionResponse;
    } catch {
      throw new LlmRequestError("LLM returned invalid response JSON", false);
    }

    const content = extractContent(payload.choices?.[0]?.message?.content);
    if (!content || !content.trim()) {
      throw new LlmRequestError("LLM returned an empty completion", true);
    }

    const cleaned = content
      .trim()
      .replace(/^```(?:json)?\s*/i, "")
      .replace(/\s*```$/i, "");

    let parsed: unknown;
    try {
      parsed = JSON.parse(cleaned);
    } catch {
      throw new LlmRequestError("LLM completion is not valid JSON", false);
    }

    try {
      return TriageEvaluationSchema.parse(parsed);
    } catch (error) {
      throw new LlmRequestError(
        `LLM completion failed schema validation: ${errorMessage(error)}`,
        false,
      );
    }
  };

  return {
    async evaluate(input: LlmEvaluateInput): Promise<TriageEvaluation> {
      let lastError: unknown;

      for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
        try {
          return await requestOnce(input);
        } catch (error) {
          lastError = error;
          if (!isRetryableError(error) || attempt >= maxRetries) {
            throw error;
          }

          const delay = Math.min(
            MAX_BACKOFF_MS,
            250 * 2 ** attempt,
          );
          options.logger.warn("llm.retry", {
            attempt: attempt + 1,
            delay_ms: delay,
            error: errorMessage(error),
          });
          await sleepImpl(delay);
        }
      }

      throw lastError instanceof Error
        ? lastError
        : new Error("vLLM request failed");
    },
  };
}
