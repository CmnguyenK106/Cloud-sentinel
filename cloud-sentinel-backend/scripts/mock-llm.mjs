import http from "node:http";

const port = Number(process.env.MOCK_LLM_PORT || 8000);

function extractText(body) {
  if (!body || !Array.isArray(body.messages)) {
    return "";
  }
  return body.messages
    .filter((message) => message.role === "user")
    .map((message) => (typeof message.content === "string" ? message.content : ""))
    .join("\n");
}

function firstMatch(value, pattern, fallback) {
  const match = value.match(pattern);
  return match && match[1] ? match[1] : fallback;
}

function classify(text) {
  const failedLogins = (text.match(/Failed password/gi) || []).length;
  const sourceIp = firstMatch(
    text,
    /\b((?:\d{1,3}\.){3}\d{1,3})\b/,
    "0.0.0.0",
  );
  const account = firstMatch(
    text,
    /(?:Failed password for(?: invalid user)?|invalid user|for user)\s+([A-Za-z0-9_.-]+)/i,
    "unknown",
  );
  const path = firstMatch(
    text,
    /"(?:GET|POST|HEAD)\s+([^\s"]+)/,
    "/",
  );

  if (failedLogins >= 2) {
    return {
      threat_category: "BRUTE_FORCE",
      severity: "HIGH",
      summary: `${failedLogins} failed SSH authentication attempts from ${sourceIp}.`,
      iocs: [{ source_ip: sourceIp, target_account: account, queried_path: "/" }],
      recommended_mitigation: [
        "Disable SSH password authentication in sshd_config.",
        "Block the source address at the firewall.",
      ],
    };
  }

  if (/\/\.env|wp-login\.php|phpmyadmin|actuator|\.git/i.test(text)) {
    return {
      threat_category: "PROBE_SCAN",
      severity: "MEDIUM",
      summary: `Sensitive path probing from ${sourceIp}.`,
      iocs: [{ source_ip: sourceIp, target_account: "none", queried_path: path }],
      recommended_mitigation: [
        "Block the source address at the web server.",
        "Review the web access log for more probes.",
      ],
    };
  }

  if (/Failed password|Invalid user/i.test(text)) {
    return {
      threat_category: "AUTH_FAILURE",
      severity: "LOW",
      summary: `Isolated SSH authentication failure from ${sourceIp}.`,
      iocs: [{ source_ip: sourceIp, target_account: account, queried_path: "/" }],
      recommended_mitigation: ["Review the SSH authentication log."],
    };
  }

  return {
    threat_category: "BENIGN",
    severity: "LOW",
    summary: "Routine traffic with no threat indicator.",
    iocs: [{ source_ip: sourceIp, target_account: "none", queried_path: path }],
    recommended_mitigation: [],
  };
}

const server = http.createServer((request, response) => {
  if (
    request.method === "GET" &&
    (request.url === "/models" || request.url === "/v1/models")
  ) {
    response.writeHead(200, { "Content-Type": "application/json" });
    response.end(
      JSON.stringify({
        object: "list",
        data: [{ id: "mock-sentinel", object: "model", owned_by: "local" }],
      }),
    );
    return;
  }

  if (
    request.method !== "POST" ||
    (request.url !== "/v1/chat/completions" &&
      request.url !== "/chat/completions")
  ) {
    response.writeHead(404, { "Content-Type": "application/json" });
    response.end(JSON.stringify({ error: "not_found" }));
    return;
  }

  let raw = "";
  request.setEncoding("utf8");
  request.on("data", (chunk) => {
    raw += chunk;
  });
  request.on("end", () => {
    let body = {};
    try {
      body = JSON.parse(raw);
    } catch {
      response.writeHead(400, { "Content-Type": "application/json" });
      response.end(JSON.stringify({ error: "invalid_json" }));
      return;
    }

    const evaluation = classify(extractText(body));
    response.writeHead(200, { "Content-Type": "application/json" });
    response.end(
      JSON.stringify({
        model: body.model || "mock-sentinel",
        choices: [
          {
            message: {
              content: JSON.stringify(evaluation),
            },
          },
        ],
      }),
    );
  });
});

server.listen(port, "127.0.0.1", () => {
  console.log(`Mock LLM listening on http://127.0.0.1:${port}`);
});

const stop = () => {
  server.close(() => process.exit(0));
};

process.on("SIGINT", stop);
process.on("SIGTERM", stop);
