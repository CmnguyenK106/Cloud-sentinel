import fs from "node:fs";
import path from "node:path";

const scenario = (process.argv[2] || "a").toLowerCase();
const append = process.argv.includes("--append");
const root = process.cwd();
const authLog = path.join(root, "mock_logs", "auth.log");
const accessLog = path.join(root, "mock_logs", "access.log");

fs.mkdirSync(path.dirname(authLog), { recursive: true });

const scenarios = {
  a: {
    auth: [
      "Oct 19 15:10:01 sentinel-vm sshd[4101]: Failed password for invalid user admin from 185.220.101.45 port 54321 ssh2",
      "Oct 19 15:10:02 sentinel-vm sshd[4102]: Failed password for root from 185.220.101.45 port 54324 ssh2",
      "Oct 19 15:10:03 sentinel-vm sshd[4103]: Failed password for invalid user guest from 185.220.101.45 port 54328 ssh2",
      "Oct 19 15:10:04 sentinel-vm sshd[4104]: Failed password for root from 185.220.101.45 port 54330 ssh2",
    ],
    access: [],
  },
  b: {
    auth: [],
    access: [
      '203.0.113.9 - - [19/Oct/2026:15:12:01 +0000] "GET /.env HTTP/1.1" 404 153 "-" "Mozilla/5.0"',
      '203.0.113.9 - - [19/Oct/2026:15:12:02 +0000] "GET /wp-login.php HTTP/1.1" 404 153 "-" "Mozilla/5.0"',
      '203.0.113.9 - - [19/Oct/2026:15:12:03 +0000] "GET /phpmyadmin HTTP/1.1" 404 153 "-" "Mozilla/5.0"',
      '203.0.113.9 - - [19/Oct/2026:15:12:04 +0000] "GET /actuator/health HTTP/1.1" 404 153 "-" "Mozilla/5.0"',
    ],
  },
  c: {
    auth: [],
    access: [
      '198.51.100.7 - - [19/Oct/2026:15:14:01 +0000] "GET / HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
      '198.51.100.7 - - [19/Oct/2026:15:14:02 +0000] "GET /health HTTP/1.1" 200 16 "-" "Mozilla/5.0"',
    ],
  },
};

const selected = scenarios[scenario];

if (!selected) {
  console.error("Usage: node scripts/seed-logs.mjs [a|b|c] [--append]");
  process.exit(1);
}

const write = (file, lines) => {
  const content = lines.length > 0 ? `\n${lines.join("\n")}\n` : "";
  if (append) {
    fs.appendFileSync(file, content);
  } else {
    fs.writeFileSync(file, lines.length > 0 ? `${lines.join("\n")}\n` : "");
  }
};

write(authLog, selected.auth);
write(accessLog, selected.access);

console.log(
  `Scenario ${scenario} written to mock_logs${append ? " with append mode" : ""}.`,
);
