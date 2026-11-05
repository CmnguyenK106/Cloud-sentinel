import crypto from "node:crypto";
import fs from "node:fs/promises";

export const DEFAULT_TAIL_BYTES = 16_384;

interface RedactionRule {
  pattern: RegExp;
  replacement: string;
}

const PRIVATE_KEY_BLOCK =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;

const REDACTION_RULES: RedactionRule[] = [
  {
    pattern: /.*-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*/gi,
    replacement: "[REDACTED_PRIVATE_KEY]",
  },
  {
    pattern: /(\bauthorization\s*:\s*(?:bearer|basic)\s+)[^\s,;]+/gi,
    replacement: "$1[REDACTED]",
  },
  {
    pattern: /(\b(?:cookie|set-cookie)\s*:\s*)[^\r\n]+/gi,
    replacement: "$1[REDACTED]",
  },
  {
    pattern:
      /\b((?:access|refresh|session|id)?[_-]?(?:token|secret)|password|passwd|pwd|api[_-]?key|access[_-]?key)\b(\s*[=:]\s*)(?:"[^"]*"|'[^']*'|[^\s&"']+)/gi,
    replacement: "$1$2[REDACTED]",
  },
  {
    pattern: /\b(bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi,
    replacement: "$1[REDACTED]",
  },
  {
    pattern: /\b(basic\s+)[A-Za-z0-9+/=]{8,}/gi,
    replacement: "$1[REDACTED]",
  },
  {
    pattern: /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b/g,
    replacement: "[REDACTED_JWT]",
  },
  {
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    replacement: "[REDACTED_AWS_KEY]",
  },
  {
    pattern: /(\b[a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:)[^@\s/]+@/gi,
    replacement: "$1[REDACTED]@",
  },
  {
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    replacement: "[REDACTED_EMAIL]",
  },
];

export function sanitizeLine(line: string): string {
  return REDACTION_RULES.reduce(
    (value, rule) => value.replace(rule.pattern, rule.replacement),
    line,
  );
}

export function sanitizeText(text: string): string {
  return text
    .replace(PRIVATE_KEY_BLOCK, "[REDACTED_PRIVATE_KEY]")
    .split(/\r?\n/)
    .map(sanitizeLine)
    .join("\n");
}

export async function readTailRawLines(
  filePath: string,
  maxLines: number,
  maxBytes: number = DEFAULT_TAIL_BYTES,
): Promise<string[]> {
  const safeMaxLines = Math.max(1, Math.trunc(maxLines));
  const safeMaxBytes = Math.max(1, Math.trunc(maxBytes));

  try {
    const handle = await fs.open(filePath, "r");
    try {
      const stat = await handle.stat();
      if (stat.size === 0) {
        return [];
      }

      const readSize = Math.min(stat.size, safeMaxBytes);
      const buffer = Buffer.alloc(readSize);
      await handle.read(buffer, 0, readSize, stat.size - readSize);

      let text = buffer.toString("utf8");
      if (stat.size > readSize) {
        const firstNewline = text.indexOf("\n");
        if (firstNewline === -1) {
          return [];
        }
        text = text.slice(firstNewline + 1);
      }

      return text
        .split(/\r?\n/)
        .filter((line) => line.length > 0)
        .slice(-safeMaxLines);
    } finally {
      await handle.close();
    }
  } catch {
    return [];
  }
}

export async function readTailLines(
  filePath: string,
  maxLines: number,
  maxBytes: number = DEFAULT_TAIL_BYTES,
): Promise<string[]> {
  const rawLines = await readTailRawLines(filePath, maxLines, maxBytes);
  const sanitized = sanitizeText(rawLines.join("\n"))
    .split(/\r?\n/)
    .filter((line) => line.length > 0);

  return sanitized.slice(-Math.max(1, Math.trunc(maxLines)));
}

export interface LogWindowOptions {
  authLogPath: string;
  accessLogPath: string;
  maxLines: number;
  maxBytes?: number;
}

export interface LogWindow {
  authLines: string[];
  accessLines: string[];
  combinedLogs: string;
  windowHash: string;
}

export async function getSanitizedLogWindow(
  options: LogWindowOptions,
): Promise<LogWindow> {
  const [authLines, accessLines] = await Promise.all([
    readTailLines(
      options.authLogPath,
      options.maxLines,
      options.maxBytes ?? DEFAULT_TAIL_BYTES,
    ),
    readTailLines(
      options.accessLogPath,
      options.maxLines,
      options.maxBytes ?? DEFAULT_TAIL_BYTES,
    ),
  ]);

  const combinedLogs = [
    "=== AUTH_LOG ===",
    ...(authLines.length > 0 ? authLines : ["(empty)"]),
    "=== ACCESS_LOG ===",
    ...(accessLines.length > 0 ? accessLines : ["(empty)"]),
  ].join("\n");

  const windowHash = crypto
    .createHash("sha256")
    .update(combinedLogs, "utf8")
    .digest("hex");

  return { authLines, accessLines, combinedLogs, windowHash };
}
