import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  getSanitizedLogWindow,
  readTailLines,
  readTailRawLines,
  sanitizeLine,
  sanitizeText,
} from "../src/collector.js";

let directory: string;
let authPath: string;
let accessPath: string;

beforeEach(() => {
  directory = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-collector-"));
  authPath = path.join(directory, "auth.log");
  accessPath = path.join(directory, "access.log");
  fs.writeFileSync(authPath, "");
  fs.writeFileSync(accessPath, "");
});

afterEach(() => {
  fs.rmSync(directory, { recursive: true, force: true });
});

describe("sanitizeLine", () => {
  it("redacts authorization values", () => {
    expect(sanitizeLine("Authorization: Bearer super-secret-token")).toBe(
      "Authorization: Bearer [REDACTED]",
    );
  });

  it("redacts password assignments", () => {
    expect(sanitizeLine("password=hunter2")).toBe("password=[REDACTED]");
    expect(sanitizeLine('password="two words"')).toBe("password=[REDACTED]");
  });

  it("redacts API keys", () => {
    expect(sanitizeLine("api_key=sk_live_123")).toBe("api_key=[REDACTED]");
  });

  it("redacts cookies", () => {
    expect(sanitizeLine("Cookie: session=abc; theme=dark")).toBe(
      "Cookie: [REDACTED]",
    );
  });

  it("redacts JWTs", () => {
    expect(
      sanitizeLine(
        "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123",
      ),
    ).toContain("[REDACTED_JWT]");
  });

  it("redacts AWS access keys", () => {
    expect(sanitizeLine("key AKIAIOSFODNN7EXAMPLE")).toBe(
      "key [REDACTED_AWS_KEY]",
    );
  });

  it("redacts email addresses", () => {
    expect(sanitizeLine("user admin@example.com failed")).toBe(
      "user [REDACTED_EMAIL] failed",
    );
  });

  it("redacts URL passwords", () => {
    expect(sanitizeLine("https://user:secret@example.com/path")).toBe(
      "https://user:[REDACTED]@example.com/path",
    );
  });

  it("keeps source IP addresses", () => {
    const line =
      "Failed password for invalid user admin from 185.220.101.45 port 54321 ssh2";

    expect(sanitizeLine(line)).toBe(line);
  });
});

describe("sanitizeText", () => {
  it("redacts private key blocks", () => {
    const text = [
      "before",
      "-----BEGIN RSA PRIVATE KEY-----",
      "MIIEsecret",
      "-----END RSA PRIVATE KEY-----",
      "after",
    ].join("\n");

    expect(sanitizeText(text)).toBe(
      "before\n[REDACTED_PRIVATE_KEY]\nafter",
    );
  });
});

describe("readTailRawLines", () => {
  it("returns the last lines", async () => {
    fs.writeFileSync(authPath, "one\ntwo\nthree\nfour\nfive\n");

    expect(await readTailRawLines(authPath, 3)).toEqual([
      "three",
      "four",
      "five",
    ]);
  });

  it("supports CRLF line endings", async () => {
    fs.writeFileSync(authPath, "one\r\ntwo\r\nthree\r\n");

    expect(await readTailRawLines(authPath, 10)).toEqual([
      "one",
      "two",
      "three",
    ]);
  });

  it("drops a partial first line when it reads from the middle", async () => {
    const lines = Array.from({ length: 200 }, (_, index) =>
      `line-${String(index).padStart(4, "0")}`,
    );
    fs.writeFileSync(authPath, lines.join("\n"));

    const result = await readTailRawLines(authPath, 1_000, 96);

    expect(result.length).toBeGreaterThan(0);
    expect(result.every((line) => /^line-\d{4}$/.test(line))).toBe(true);
  });

  it("returns an empty list for a file with no newline and a middle read", async () => {
    fs.writeFileSync(authPath, "x".repeat(500));

    expect(await readTailRawLines(authPath, 10, 50)).toEqual([]);
  });

  it("returns an empty list for a missing file", async () => {
    expect(
      await readTailRawLines(path.join(directory, "missing.log"), 10),
    ).toEqual([]);
  });

  it("returns an empty list for an empty file", async () => {
    expect(await readTailRawLines(authPath, 10)).toEqual([]);
  });
});

describe("readTailLines", () => {
  it("sanitizes the returned lines", async () => {
    fs.writeFileSync(
      authPath,
      "password=hunter2\nuser admin@example.com\nnormal line\n",
    );

    expect(await readTailLines(authPath, 10)).toEqual([
      "password=[REDACTED]",
      "user [REDACTED_EMAIL]",
      "normal line",
    ]);
  });
});

describe("getSanitizedLogWindow", () => {
  it("builds a sanitized window and a stable hash", async () => {
    fs.writeFileSync(
      authPath,
      [
        "Oct 19 15:10:01 sentinel-vm sshd[4101]: Failed password for invalid user admin from 185.220.101.45 port 54321 ssh2",
        "password=hunter2",
      ].join("\n"),
    );
    fs.writeFileSync(
      accessPath,
      '185.220.101.45 - - "GET /.env?api_key=sk_live_999 HTTP/1.1" 404 153',
    );

    const window = await getSanitizedLogWindow({
      authLogPath: authPath,
      accessLogPath: accessPath,
      maxLines: 25,
    });

    expect(window.combinedLogs).toContain("=== AUTH_LOG ===");
    expect(window.combinedLogs).toContain("=== ACCESS_LOG ===");
    expect(window.combinedLogs).toContain("185.220.101.45");
    expect(window.combinedLogs).not.toContain("hunter2");
    expect(window.combinedLogs).not.toContain("sk_live_999");
    expect(window.windowHash).toMatch(/^[a-f0-9]{64}$/);

    const second = await getSanitizedLogWindow({
      authLogPath: authPath,
      accessLogPath: accessPath,
      maxLines: 25,
    });
    expect(second.windowHash).toBe(window.windowHash);

    fs.appendFileSync(accessPath, "\nGET /health HTTP/1.1");
    const third = await getSanitizedLogWindow({
      authLogPath: authPath,
      accessLogPath: accessPath,
      maxLines: 25,
    });
    expect(third.windowHash).not.toBe(window.windowHash);
  });

  it("uses placeholders for empty logs", async () => {
    const window = await getSanitizedLogWindow({
      authLogPath: authPath,
      accessLogPath: accessPath,
      maxLines: 25,
    });

    expect(window.authLines).toEqual([]);
    expect(window.accessLines).toEqual([]);
    expect(window.combinedLogs).toContain("(empty)");
  });

  it("applies the line limit to each file", async () => {
    fs.writeFileSync(authPath, "a1\na2\na3\n");
    fs.writeFileSync(accessPath, "b1\nb2\nb3\n");

    const window = await getSanitizedLogWindow({
      authLogPath: authPath,
      accessLogPath: accessPath,
      maxLines: 2,
    });

    expect(window.authLines).toEqual(["a2", "a3"]);
    expect(window.accessLines).toEqual(["b2", "b3"]);
  });
});
