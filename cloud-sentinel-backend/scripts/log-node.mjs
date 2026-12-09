import fs from "node:fs";
import http from "node:http";
import path from "node:path";

const SCENARIOS = new Set([
  "benign",
  "brute_force",
  "probe_scan",
  "mixed",
  "burst",
]);

const root = process.cwd();
const logDir = path.resolve(process.env.LOG_DIR || path.join(root, "mock_logs"));
const authLogPath = path.join(logDir, "auth.log");
const accessLogPath = path.join(logDir, "access.log");
const port = Number(process.env.LOG_NODE_PORT || 9100);
const host = process.env.LOG_NODE_HOST || "127.0.0.1";
const token = process.env.LOG_NODE_TOKEN || "";
const maxLogBytes = Number(process.env.LOG_NODE_MAX_BYTES || 5_000_000);

const users = ["root", "admin", "guest", "oracle", "deploy", "ubuntu", "test"];
const sourceIps = [
  "185.220.101.45",
  "203.0.113.9",
  "198.51.100.7",
  "192.0.2.44",
  "45.155.205.233",
  "89.248.165.76",
];
const benignPaths = [
  "/",
  "/health",
  "/api/status",
  "/dashboard",
  "/assets/app.css",
  "/favicon.ico",
];
const probePaths = [
  "/.env",
  "/wp-login.php",
  "/phpmyadmin",
  "/actuator/health",
  "/.git/config",
  "/server-status",
  "/config.json",
  "/backup.zip",
];
const userAgents = [
  "Mozilla/5.0",
  "curl/8.0",
  "Custom-Scanner/1.0",
  "python-requests/2.32",
];
const months = [
  "Jan",
  "Feb",
  "Mar",
  "Apr",
  "May",
  "Jun",
  "Jul",
  "Aug",
  "Sep",
  "Oct",
  "Nov",
  "Dec",
];

let scenario = SCENARIOS.has(process.env.LOG_SCENARIO || "")
  ? process.env.LOG_SCENARIO
  : "mixed";
const configuredRate = Number(process.env.LOG_RATE || 2);
let rate = Number.isFinite(configuredRate)
  ? Math.min(20, Math.max(0.1, configuredRate))
  : 2;
let paused = false;
let linesWritten = 0;
let lastLineAt = null;
let timer = null;
const startedAt = new Date().toISOString();

fs.mkdirSync(logDir, { recursive: true });
for (const file of [authLogPath, accessLogPath]) {
  if (!fs.existsSync(file)) {
    fs.writeFileSync(file, "");
  }
}

function pick(values) {
  return values[Math.floor(Math.random() * values.length)];
}

function pad(value) {
  return String(value).padStart(2, "0");
}

function syslogTime(date) {
  return `${months[date.getMonth()]} ${String(date.getDate()).padStart(2, "0")} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

function accessTime(date) {
  const offset = -date.getTimezoneOffset();
  const sign = offset >= 0 ? "+" : "-";
  const absolute = Math.abs(offset);
  return `${String(date.getDate()).padStart(2, "0")}/${months[date.getMonth()]}/${date.getFullYear()}:${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())} ${sign}${pad(Math.floor(absolute / 60))}${pad(absolute % 60)}`;
}

function authLine(forceFailure = false) {
  const now = new Date();
  const ip = pick(sourceIps);
  const user = pick(users);
  const pid = 4000 + Math.floor(Math.random() * 600);
  const sourcePort = 54000 + Math.floor(Math.random() * 1000);
  const kind = forceFailure ? Math.random() * 0.9 : Math.random();
  const prefix = `${syslogTime(now)} sentinel-node sshd[${pid}]:`;

  if (kind < 0.45) {
    return `${prefix} Failed password for invalid user ${user} from ${ip} port ${sourcePort} ssh2`;
  }
  if (kind < 0.75) {
    return `${prefix} Failed password for ${user} from ${ip} port ${sourcePort} ssh2`;
  }
  if (kind < 0.9) {
    return `${prefix} Invalid user ${user} from ${ip} port ${sourcePort}`;
  }
  return `${prefix} Accepted password for ${user} from ${ip} port ${sourcePort} ssh2`;
}

function accessLine(kind) {
  const now = new Date();
  const ip = pick(sourceIps);
  const probe = kind === "probe";
  const pathValue = probe ? pick(probePaths) : pick(benignPaths);
  const status = probe ? 404 : Math.random() < 0.04 ? 500 : 200;
  const bytes = 100 + Math.floor(Math.random() * 900);
  const method = Math.random() < 0.12 ? "POST" : "GET";
  const agent = probe ? "Custom-Scanner/1.0" : pick(userAgents);
  return `${ip} - - [${accessTime(now)}] "${method} ${pathValue} HTTP/1.1" ${status} ${bytes} "-" "${agent}"`;
}

function rotate(file) {
  try {
    const size = fs.statSync(file).size;
    if (size < maxLogBytes) {
      return;
    }
    const backup = `${file}.1`;
    if (fs.existsSync(backup)) {
      fs.rmSync(backup, { force: true });
    }
    fs.renameSync(file, backup);
    fs.writeFileSync(file, "");
  } catch {
    return;
  }
}

function append(source, line) {
  const file = source === "auth" ? authLogPath : accessLogPath;
  rotate(file);
  fs.appendFileSync(file, `${line}\n`, "utf8");
  linesWritten += 1;
  lastLineAt = new Date().toISOString();
}

function generate() {
  const random = Math.random();

  if (scenario === "brute_force") {
    append("auth", authLine(true));
    return;
  }

  if (scenario === "probe_scan") {
    append("access", accessLine("probe"));
    return;
  }

  if (scenario === "burst") {
    if (random < 0.75) {
      append("auth", authLine(true));
    } else {
      append("access", accessLine("probe"));
    }
    return;
  }

  if (scenario === "benign") {
    if (random < 0.25) {
      const now = new Date();
      const pid = 4000 + Math.floor(Math.random() * 600);
      append(
        "auth",
        `${syslogTime(now)} sentinel-node sshd[${pid}]: Accepted password for ${pick(["deploy", "ubuntu"])} from ${pick(sourceIps)} port ${54000 + Math.floor(Math.random() * 1000)} ssh2`,
      );
    } else {
      append("access", accessLine("benign"));
    }
    return;
  }

  if (random < 0.55) {
    append("access", accessLine("benign"));
  } else if (random < 0.75) {
    append("access", accessLine("probe"));
  } else {
    append("auth", authLine(false));
  }
}

function schedule() {
  if (timer) {
    clearTimeout(timer);
    timer = null;
  }
  if (paused) {
    return;
  }

  const delay = Math.max(50, Math.round(1000 / rate));
  timer = setTimeout(() => {
    if (!paused) {
      generate();
      schedule();
    }
  }, delay);
}

function fileSize(file) {
  try {
    return fs.statSync(file).size;
  } catch {
    return 0;
  }
}

function status() {
  return {
    paused,
    scenario,
    lines_per_second: rate,
    lines_written: linesWritten,
    started_at: startedAt,
    last_line_at: lastLineAt,
    auth_log_path: authLogPath,
    access_log_path: accessLogPath,
    auth_bytes: fileSize(authLogPath),
    access_bytes: fileSize(accessLogPath),
  };
}

function send(response, statusCode, payload) {
  response.writeHead(statusCode, {
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
  });
  response.end(JSON.stringify(payload));
}

function authorized(request) {
  if (!token) {
    return true;
  }
  return request.headers.authorization === `Bearer ${token}`;
}

function readBody(request) {
  return new Promise((resolve, reject) => {
    let raw = "";
    request.setEncoding("utf8");
    request.on("data", (chunk) => {
      raw += chunk;
      if (raw.length > 16_384) {
        reject(new Error("body too large"));
        request.destroy();
      }
    });
    request.on("end", () => {
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error("invalid JSON"));
      }
    });
    request.on("error", reject);
  });
}

const server = http.createServer(async (request, response) => {
  if (!authorized(request)) {
    send(response, 401, { error: "unauthorized" });
    return;
  }

  if (request.method === "GET" && request.url === "/status") {
    send(response, 200, status());
    return;
  }

  if (request.method !== "POST") {
    send(response, 404, { error: "not_found" });
    return;
  }

  try {
    const body = await readBody(request);

    if (request.url === "/scenario") {
      if (!SCENARIOS.has(body.scenario)) {
        send(response, 400, { error: "invalid_scenario" });
        return;
      }
      scenario = body.scenario;
      send(response, 200, status());
      return;
    }

    if (request.url === "/rate") {
      const nextRate = Number(body.lines_per_second);
      if (!Number.isFinite(nextRate) || nextRate < 0.1 || nextRate > 20) {
        send(response, 400, { error: "invalid_rate" });
        return;
      }
      rate = nextRate;
      schedule();
      send(response, 200, status());
      return;
    }

    if (request.url === "/pause") {
      paused = true;
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      send(response, 200, status());
      return;
    }

    if (request.url === "/resume") {
      paused = false;
      schedule();
      send(response, 200, status());
      return;
    }

    send(response, 404, { error: "not_found" });
  } catch (error) {
    send(response, 400, {
      error: error instanceof Error ? error.message : "invalid_request",
    });
  }
});

server.listen(port, host, () => {
  console.log(`Log node listening on http://${host}:${port}`);
  console.log(`Auth log: ${authLogPath}`);
  console.log(`Access log: ${accessLogPath}`);
  console.log(`Scenario: ${scenario}, rate: ${rate} lines/s`);
  schedule();
});

const stop = () => {
  if (timer) {
    clearTimeout(timer);
  }
  server.close(() => process.exit(0));
};

process.on("SIGINT", stop);
process.on("SIGTERM", stop);
