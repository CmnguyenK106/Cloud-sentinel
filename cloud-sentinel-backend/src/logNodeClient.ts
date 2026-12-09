import type { Logger } from "./logger.js";

export type LogScenario =
  | "benign"
  | "brute_force"
  | "probe_scan"
  | "mixed"
  | "burst";

export interface LogNodeStatus {
  reachable: boolean;
  configured?: boolean;
  mode?: "host" | "node";
  paused?: boolean;
  scenario?: LogScenario;
  lines_per_second?: number;
  lines_written?: number;
  started_at?: string;
  last_line_at?: string | null;
  auth_log_path?: string;
  access_log_path?: string;
  auth_bytes?: number;
  access_bytes?: number;
  error?: string;
}

export interface LogNodeClient {
  status(): Promise<LogNodeStatus>;
  setScenario(scenario: LogScenario): Promise<void>;
  setRate(linesPerSecond: number): Promise<void>;
  pause(): Promise<void>;
  resume(): Promise<void>;
}

export interface LogNodeClientOptions {
  baseUrl: string;
  token?: string;
  logger: Logger;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function createLogNodeClient(
  options: LogNodeClientOptions,
): LogNodeClient {
  const baseUrl = options.baseUrl.replace(/\/+$/, "");
  const timeoutMs = options.timeoutMs ?? 2_000;
  const fetchImpl = options.fetchImpl ?? fetch;

  const headers = (): Record<string, string> => {
    const result: Record<string, string> = {
      Accept: "application/json",
    };
    if (options.token) {
      result.Authorization = `Bearer ${options.token}`;
    }
    return result;
  };

  const control = async (
    path: string,
    body: Record<string, unknown>,
  ): Promise<void> => {
    const response = await fetchImpl(`${baseUrl}${path}`, {
      method: "POST",
      headers: {
        ...headers(),
        "Content-Type": "application/json",
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (!response.ok) {
      throw new Error(`Log node HTTP ${response.status}`);
    }
  };

  return {
    async status(): Promise<LogNodeStatus> {
      try {
        const response = await fetchImpl(`${baseUrl}/status`, {
          headers: headers(),
          signal: AbortSignal.timeout(timeoutMs),
        });

        if (!response.ok) {
          return {
            reachable: false,
            configured: true,
            mode: "node",
            error: `HTTP ${response.status}`,
          };
        }

        const payload = (await response.json()) as Omit<
          LogNodeStatus,
          "reachable"
        >;

        return {
          ...payload,
          reachable: true,
          configured: true,
          mode: "node",
        };
      } catch (error) {
        options.logger.debug("log_node.status_failed", {
          error: errorMessage(error),
        });
        return {
          reachable: false,
          configured: true,
          mode: "node",
          error: errorMessage(error),
        };
      }
    },

    async setScenario(scenario: LogScenario): Promise<void> {
      await control("/scenario", { scenario });
    },

    async setRate(linesPerSecond: number): Promise<void> {
      await control("/rate", { lines_per_second: linesPerSecond });
    },

    async pause(): Promise<void> {
      await control("/pause", {});
    },

    async resume(): Promise<void> {
      await control("/resume", {});
    },
  };
}
