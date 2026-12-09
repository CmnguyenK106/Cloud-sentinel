(() => {
  "use strict";

  const state = {
    incidents: [],
    forensics: [],
    authRequired: true,
    authenticated: false,
    severity: "",
    search: "",
    sse: null,
    logSse: null,
    refreshTimer: null,
    logStatusTimer: null,
    toastTimer: null,
    searchTimer: null,
    logs: [],
    logsPaused: false,
    logFilter: "all",
    autoScroll: true,
    maxLogs: 500,
  };

  const $ = (id) => document.getElementById(id);

  function createElement(tag, className) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    return node;
  }

  function setText(id, value) {
    const node = $(id);
    if (node) {
      node.textContent = value;
    }
  }

  function valueOr(value, fallback = "--") {
    if (value === undefined || value === null || value === "") {
      return fallback;
    }
    return String(value);
  }

  function formatDecimal(value, digits) {
    const number = Number(value);
    return Number.isFinite(number) ? number.toFixed(digits) : "--";
  }

  function formatTime(value) {
    if (!value) {
      return "--";
    }
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) {
      return String(value);
    }
    return date.toLocaleString(undefined, {
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  }

  function formatBytes(value) {
    const number = Number(value);
    if (!Number.isFinite(number)) {
      return "--";
    }
    const units = ["B", "KB", "MB", "GB"];
    let size = Math.max(0, number);
    let index = 0;
    while (size >= 1024 && index < units.length - 1) {
      size /= 1024;
      index += 1;
    }
    return `${size.toFixed(index === 0 ? 0 : 1)} ${units[index]}`;
  }

  function formatDuration(milliseconds) {
    const value = Number(milliseconds);
    if (!Number.isFinite(value) || value <= 0) {
      return "Ready";
    }
    const seconds = Math.ceil(value / 1000);
    return seconds >= 60 ? `${Math.ceil(seconds / 60)} min` : `${seconds} s`;
  }

  function severityClass(severity) {
    return `sev-${String(severity || "unknown").toLowerCase()}`;
  }

  function isAlert(severity) {
    return severity === "HIGH" || severity === "CRITICAL";
  }

  function canCallApi() {
    return !state.authRequired || state.authenticated;
  }

  function setConnection(mode) {
    const labels = {
      online: "Agent live",
      reconnecting: "Reconnecting",
      offline: "Agent offline",
    };
    const pill = $("connection");
    if (pill) {
      pill.className = `status-pill ${mode}`;
    }
    setText("connection-label", labels[mode] || mode);
    setText("footer-status", labels[mode] || mode);
  }

  function setLlmPill(reachable) {
    const pill = $("llm-pill");
    if (pill) {
      pill.className = `status-pill ${reachable ? "online" : "offline"}`;
    }
    setText(
      "llm-pill-label",
      reachable ? "AI analysis online" : "AI analysis offline",
    );
  }

  function setChip(id, mode, label) {
    const chip = $(id);
    if (chip) {
      chip.className = `status-chip ${mode}`;
      chip.textContent = label;
    }
  }

  function showToast(message, type = "info") {
    const toast = $("toast");
    if (!toast) {
      return;
    }
    toast.textContent = message;
    toast.className = `toast show ${type}`;
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => {
      toast.className = "toast";
    }, 4_000);
  }

  function disconnectIncidentSse() {
    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }
  }

  function disconnectLogSse() {
    if (state.logSse) {
      state.logSse.close();
      state.logSse = null;
    }
  }

  function disconnectStreams() {
    disconnectIncidentSse();
    disconnectLogSse();
  }

  function showLogin(message) {
    state.authRequired = true;
    state.authenticated = false;
    $("login-view").classList.remove("hidden");
    $("app-view").classList.add("hidden");
    $("logout-btn").classList.add("hidden");
    setConnection("offline");
    disconnectStreams();
    setText("login-error", message || "");
    $("token").focus();
  }

  function showApp() {
    $("login-view").classList.add("hidden");
    $("app-view").classList.remove("hidden");
    $("logout-btn").classList.toggle("hidden", !state.authRequired);
  }

  async function api(path, options = {}) {
    const init = { credentials: "same-origin", ...options };
    if (options.body !== undefined) {
      init.headers = {
        "Content-Type": "application/json",
        ...(options.headers || {}),
      };
    }

    const response = await fetch(path, init);
    if (response.status === 401) {
      throw new Error("Unauthorized");
    }

    if (!response.ok) {
      const payload = await response.json().catch(() => ({}));
      throw new Error(
        payload.message || payload.error || `Request failed (${response.status})`,
      );
    }

    return response.status === 204 ? null : response.json();
  }

  function renderTelemetry(telemetry) {
    setText("telemetry-cpu", formatDecimal(telemetry.cpu_load_1m, 2));
    setText("telemetry-ram", `${formatDecimal(telemetry.ram_usage_percent, 1)}%`);
    setText("telemetry-uptime", `${formatDecimal(telemetry.uptime_hours, 2)} h`);
    setText("telemetry-env", valueOr(telemetry.environment));
    setText("telemetry-shape", valueOr(telemetry.oci_shape));
    setText("telemetry-instance", valueOr(telemetry.oci_instance_id));
    setText("telemetry-ad", valueOr(telemetry.oci_ad));
    setText("telemetry-updated", new Date().toLocaleTimeString());
  }

  function emptyState(message) {
    const node = createElement("div", "empty-state");
    node.textContent = message;
    return node;
  }

  function iocChip(label, value) {
    const item = createElement("div", "ioc");
    const labelNode = createElement("span", "ioc-label");
    labelNode.textContent = label;
    const code = createElement("code");
    code.textContent = valueOr(value);
    item.append(labelNode, code);
    return item;
  }

  function createIncidentCard(incident) {
    const card = createElement(
      "article",
      `incident ${severityClass(incident.severity)}`,
    );
    const head = createElement("div", "incident-head");
    const badge = createElement(
      "span",
      `badge ${severityClass(incident.severity)}`,
    );
    badge.textContent = valueOr(incident.severity, "UNKNOWN");
    const category = createElement("span", "category");
    category.textContent = valueOr(incident.threat_category, "UNKNOWN");
    const meta = createElement("span", "incident-meta");
    meta.textContent = `#${valueOr(incident.id)} · ${formatTime(incident.timestamp)} · ${valueOr(incident.latency_ms)} ms`;
    head.append(badge, category, meta);

    const summary = createElement("p", "incident-summary");
    summary.textContent = valueOr(incident.summary, "No summary.");

    card.append(head, summary);

    const iocs = Array.isArray(incident.iocs) ? incident.iocs : [];
    if (iocs.length > 0) {
      const block = createElement("div", "ioc-block");
      const title = createElement("h4", "mini-title");
      title.textContent = "Indicators of compromise";
      const grid = createElement("div", "ioc-grid");
      for (const ioc of iocs) {
        grid.append(
          iocChip("Source IP", ioc.source_ip),
          iocChip("Account", ioc.target_account),
          iocChip("Path", ioc.queried_path),
        );
      }
      block.append(title, grid);
      card.append(block);
    }

    const mitigations = Array.isArray(incident.recommended_mitigation)
      ? incident.recommended_mitigation
      : [];
    if (mitigations.length > 0) {
      const block = createElement("div", "mitigation-block");
      const title = createElement("h4", "mini-title");
      title.textContent = "Recommended mitigation";
      const list = createElement("ul");
      for (const mitigation of mitigations) {
        const item = createElement("li");
        item.textContent = valueOr(mitigation);
        list.append(item);
      }
      block.append(title, list);
      card.append(block);
    }

    const details = createElement("details", "incident-logs");
    const detailsSummary = createElement("summary");
    detailsSummary.textContent = "Show sanitized logs";
    const logs = createElement("pre");
    logs.textContent = valueOr(incident.raw_sanitized_logs, "(empty)");
    details.append(detailsSummary, logs);
    card.append(details);

    return card;
  }

  function renderTimeline() {
    const timeline = $("timeline");
    timeline.replaceChildren();
    setText(
      "incident-count",
      `${state.incidents.length} incident${state.incidents.length === 1 ? "" : "s"}`,
    );

    if (state.incidents.length === 0) {
      timeline.append(
        emptyState("No incidents yet. Run an analysis to create the first record."),
      );
      return;
    }

    for (const incident of state.incidents) {
      timeline.append(createIncidentCard(incident));
    }
  }

  function flattenForensics(incidents) {
    return incidents.flatMap((incident) =>
      (Array.isArray(incident.iocs) ? incident.iocs : []).map((ioc) => ({
        incident_id: incident.id,
        timestamp: incident.timestamp,
        severity: incident.severity,
        category: incident.threat_category,
        source_ip: ioc.source_ip,
        target_account: ioc.target_account,
        queried_path: ioc.queried_path,
      })),
    );
  }

  function filteredForensics() {
    const needle = state.search.toLowerCase();
    return state.forensics.filter((row) => {
      if (state.severity && row.severity !== state.severity) {
        return false;
      }
      if (!needle) {
        return true;
      }
      const haystack = [
        row.timestamp,
        row.severity,
        row.category,
        row.source_ip,
        row.target_account,
        row.queried_path,
        row.incident_id,
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(needle);
    });
  }

  function appendCell(row, value) {
    const cell = createElement("td");
    cell.textContent = valueOr(value);
    row.append(cell);
  }

  function appendCodeCell(row, value) {
    const cell = createElement("td");
    const code = createElement("code");
    code.textContent = valueOr(value);
    cell.append(code);
    row.append(cell);
  }

  function renderForensics() {
    const body = $("forensics-body");
    body.replaceChildren();
    const rows = filteredForensics();
    setText(
      "forensics-count",
      `${rows.length} indicator${rows.length === 1 ? "" : "s"}`,
    );

    if (rows.length === 0) {
      const row = createElement("tr");
      const cell = createElement("td", "empty-cell");
      cell.colSpan = 7;
      cell.textContent = "No indicators match the current filter.";
      row.append(cell);
      body.append(row);
      return;
    }

    for (const row of rows) {
      const tableRow = createElement("tr", severityClass(row.severity));
      appendCell(tableRow, formatTime(row.timestamp));

      const severityCell = createElement("td");
      const badge = createElement(
        "span",
        `badge ${severityClass(row.severity)}`,
      );
      badge.textContent = valueOr(row.severity, "UNKNOWN");
      severityCell.append(badge);
      tableRow.append(severityCell);

      appendCell(tableRow, row.category);
      appendCodeCell(tableRow, row.source_ip);
      appendCell(tableRow, row.target_account);
      appendCodeCell(tableRow, row.queried_path);
      appendCell(tableRow, `#${valueOr(row.incident_id)}`);
      body.append(tableRow);
    }
  }

  function renderLogs() {
    const container = $("log-stream");
    const entries = state.logs.filter(
      (entry) => state.logFilter === "all" || entry.source === state.logFilter,
    );
    container.replaceChildren();
    setText("log-count", `${entries.length} line${entries.length === 1 ? "" : "s"}`);

    if (entries.length === 0) {
      container.append(emptyState("No log lines yet. Start the log node."));
      return;
    }

    for (const entry of entries) {
      const suspicious =
        /Failed password|Invalid user|401|404|\/\.env|wp-login|phpmyadmin|actuator|\.git|server-status|backup|config\.json/i.test(
          entry.line,
        );
      const line = createElement(
        "div",
        `log-line${suspicious ? " suspicious" : ""}`,
      );
      const source = createElement(
        "span",
        `log-source${entry.source === "access" ? " access" : ""}`,
      );
      source.textContent = entry.source;
      const time = createElement("span", "log-time");
      time.textContent = new Date(entry.received_at).toLocaleTimeString();
      const text = createElement("span", "log-text");
      text.textContent = entry.line;
      line.append(source, time, text);
      container.append(line);
    }

    if (state.autoScroll) {
      container.scrollTop = container.scrollHeight;
    }
  }

  function appendLogEntries(entries) {
    if (!Array.isArray(entries) || entries.length === 0) {
      return;
    }
    if (state.logsPaused) {
      return;
    }
    state.logs.push(...entries);
    if (state.logs.length > state.maxLogs) {
      state.logs.splice(0, state.logs.length - state.maxLogs);
    }
    renderLogs();
  }

  function renderNodeStatus(node) {
    const reachable = Boolean(node && node.reachable);
    const paused = Boolean(node && node.paused);
    const hostMode = Boolean(node && node.configured === false);

    if (hostMode) {
      setChip("node-status", "online", "Host logs");
      setText(
        "node-summary",
        "Reading real host logs on this EC2 instance. The local log generator is not used.",
      );
      setText("node-scenario", "Host");
      setText("node-rate", "Live");
      setText("node-lines", "--");
      setText("node-last", "--");
      setText("node-auth-size", "--");
      setText("node-access-size", "--");
      setNodeControlsVisible(false);
      return;
    }

    setNodeControlsVisible(true);
    setChip(
      "node-status",
      reachable ? (paused ? "warn" : "online") : "offline",
      reachable ? (paused ? "Paused" : "Online") : "Offline",
    );

    if (!reachable) {
      setText("node-summary", valueOr(node?.error, "Start the log node to create live traffic."));
      setText("node-scenario", "--");
      setText("node-rate", "--");
      setText("node-lines", "--");
      setText("node-last", "--");
      setText("node-auth-size", "--");
      setText("node-access-size", "--");
      setControlsDisabled(true);
      return;
    }

    setControlsDisabled(false);
    setText(
      "node-summary",
      `${valueOr(node.scenario, "mixed")} traffic at ${valueOr(node.lines_per_second, "--")} lines per second.`,
    );
    setText("node-scenario", valueOr(node.scenario));
    setText("node-rate", `${valueOr(node.lines_per_second, "--")}/s`);
    setText("node-lines", valueOr(node.lines_written));
    setText("node-last", formatTime(node.last_line_at));
    setText("node-auth-size", formatBytes(node.auth_bytes));
    setText("node-access-size", formatBytes(node.access_bytes));

    for (const button of document.querySelectorAll("[data-scenario]")) {
      button.classList.toggle("active", button.dataset.scenario === node.scenario);
    }

    $("node-pause").disabled = paused;
    $("node-resume").disabled = !paused;
  }

  function setNodeControlsVisible(visible) {
    $("node-scenario-controls").classList.toggle("hidden", !visible);
    $("node-controls").classList.toggle("hidden", !visible);
  }

  function setControlsDisabled(disabled) {
    for (const button of document.querySelectorAll("[data-scenario]")) {
      button.disabled = disabled;
    }
    $("node-pause").disabled = disabled;
    $("node-resume").disabled = disabled;
  }

  function renderAgentStatus(agent) {
    if (!agent) {
      setChip("agent-status", "offline", "Offline");
      setText("agent-read", "--");
      setText("agent-pending", "--");
      setText("agent-batch", "--");
      setText("agent-next", "--");
      setText("agent-total", "--");
      setText("agent-interval", "--");
      setText("agent-paths", "--");
      return;
    }

    setChip("agent-status", "online", "Watching");
    setText("agent-read", formatTime(agent.last_read_at));
    setText("agent-pending", valueOr(agent.pending_lines));
    setText("agent-batch", `${valueOr(agent.last_batch_size)} lines`);
    setText(
      "agent-next",
      agent.pending_lines > 0 ? formatDuration(agent.next_analysis_in_ms) : "Idle",
    );
    setText("agent-total", valueOr(agent.total_lines_read));
    setText("agent-interval", `${formatDecimal(agent.read_interval_ms / 1000, 0)} s`);
    setText(
      "agent-paths",
      `${valueOr(agent.auth_log_path)} · ${valueOr(agent.access_log_path)}`,
    );
  }

  async function loadLogStatus() {
    if (!canCallApi()) {
      return;
    }
    try {
      const data = await api("/api/logs/status");
      renderNodeStatus(data.node || null);
      renderAgentStatus(data.agent || null);
    } catch (error) {
      if (error.message === "Unauthorized") {
        return;
      }
      renderNodeStatus({
        reachable: false,
        error: error.message || "Log status unavailable",
      });
      renderAgentStatus(null);
    }
  }

  async function loadRecentLogs() {
    if (!canCallApi()) {
      return;
    }
    try {
      const data = await api("/api/logs/recent?limit=300");
      state.logs = Array.isArray(data.lines) ? data.lines : [];
      renderLogs();
    } catch (error) {
      if (error.message !== "Unauthorized") {
        showToast(error.message || "Cannot load recent logs.", "error");
      }
    }
  }

  async function loadLlmStatus() {
    if (!canCallApi()) {
      return;
    }
    try {
      const status = await api("/api/llm/status");
      const reachable = Boolean(status.reachable);
      setText("llm-node-title", "AI analysis");
      setChip("llm-node-status", reachable ? "online" : "offline", reachable ? "Online" : "Offline");
      setText(
        "llm-node-model",
        reachable
          ? "Sanitized logs are analyzed by the configured AI model."
          : "AI analysis is not reachable.",
      );
      setText("llm-node-host", reachable ? "Remote" : "--");
      setText(
        "llm-node-latency",
        reachable ? `${valueOr(status.latency_ms)} ms` : valueOr(status.error, "unreachable"),
      );
      let reasoning = "Unknown";
      if (status.thinking === "disabled") {
        reasoning = "Off";
      } else if (status.thinking === "enabled") {
        reasoning = `On (${status.reasoning_effort && status.reasoning_effort !== "default" ? status.reasoning_effort : "high"})`;
      } else if (status.thinking) {
        reasoning = "Service default";
      }
      setText("llm-node-reasoning", reasoning);
      setText("llm-node-key", status.api_key_configured ? "Configured" : "Missing");
      setLlmPill(reachable);
    } catch (error) {
      if (error.message === "Unauthorized") {
        return;
      }
      setChip("llm-node-status", "offline", "Offline");
      setText("llm-node-title", "AI analysis");
      setText("llm-node-model", "AI analysis is unavailable.");
      setText("llm-node-host", "--");
      setText("llm-node-latency", "--");
      setText("llm-node-reasoning", "--");
      setText("llm-node-key", "--");
      setLlmPill(false);
    }
  }

  function connectIncidentSse() {
    if (typeof EventSource === "undefined") {
      setConnection("reconnecting");
      return;
    }

    disconnectIncidentSse();
    const source = new EventSource("/api/stream");
    state.sse = source;

    source.addEventListener("connected", () => {
      setConnection("online");
    });

    source.addEventListener("heartbeat", () => {
      setConnection("online");
    });

    source.addEventListener("new_incident", (event) => {
      try {
        const incident = JSON.parse(event.data);
        if (!incident || typeof incident.id !== "number") {
          return;
        }
        showToast(
          `${incident.severity}: ${incident.threat_category} #${incident.id}`,
          isAlert(incident.severity) ? "error" : "success",
        );
        void loadDashboard({ quiet: true });
      } catch {
        return;
      }
    });

    source.onerror = () => {
      setConnection("reconnecting");
    };
  }

  function connectLogSse() {
    if (typeof EventSource === "undefined") {
      setChip("agent-status", "warn", "Polling");
      return;
    }

    disconnectLogSse();
    const source = new EventSource("/api/logs/stream");
    state.logSse = source;

    source.addEventListener("connected", () => {
      setChip("agent-status", "online", "Watching");
    });

    source.addEventListener("log_batch", (event) => {
      try {
        appendLogEntries(JSON.parse(event.data));
      } catch {
        return;
      }
    });

    source.onerror = () => {
      setChip("agent-status", "warn", "Reconnecting");
    };
  }

  async function loadDashboard({ quiet = false } = {}) {
    try {
      const data = await api("/api/dashboard");
      state.incidents = Array.isArray(data.incidents) ? data.incidents : [];
      state.forensics = flattenForensics(state.incidents);
      state.authRequired = Boolean(data.auth_required);
      state.authenticated = state.authRequired;
      renderTelemetry(data.telemetry || {});
      renderTimeline();
      renderForensics();
      showApp();
      setConnection("online");
      $("logout-btn").classList.toggle("hidden", !state.authRequired);
      if (!quiet) {
        showToast("Dashboard updated.", "success");
      }
      void loadLogStatus();
      void loadLlmStatus();
      return true;
    } catch (error) {
      if (error.message === "Unauthorized") {
        showLogin(
          state.authenticated ? "Session expired. Sign in again." : "",
        );
      } else {
        setConnection("offline");
        if (!quiet) {
          showToast(error.message || "Cannot reach the API.", "error");
        }
      }
      return false;
    }
  }

  async function handleLogin(event) {
    event.preventDefault();
    const input = $("token");
    const button = $("login-btn");
    const token = input.value.trim();
    if (!token) {
      setText("login-error", "Enter the operator token.");
      input.focus();
      return;
    }

    button.disabled = true;
    setText("login-error", "");

    try {
      await api("/api/session", {
        method: "POST",
        body: JSON.stringify({ token }),
      });
      input.value = "";
      const loaded = await loadDashboard({ quiet: true });
      if (loaded) {
        connectIncidentSse();
        connectLogSse();
        void loadRecentLogs();
        void loadLogStatus();
        void loadLlmStatus();
        showToast("Signed in.", "success");
      }
    } catch (error) {
      setText(
        "login-error",
        error.message === "Unauthorized"
          ? "Invalid operator token."
          : error.message || "Sign in failed.",
      );
    } finally {
      button.disabled = false;
    }
  }

  async function handleLogout() {
    disconnectStreams();
    try {
      await api("/api/session", { method: "DELETE" });
    } catch {
      setConnection("offline");
    }
    showLogin("");
    showToast("Signed out.", "success");
  }

  async function handleTrigger() {
    const button = $("trigger-btn");
    button.disabled = true;
    button.textContent = "Analyzing...";

    try {
      const result = await api("/api/triage/trigger", { method: "POST" });
      const incident = result.incident || {};
      showToast(
        `${valueOr(incident.severity, "Result")}: ${valueOr(incident.threat_category, "triage complete")}`,
        isAlert(incident.severity) ? "error" : "success",
      );
      await loadDashboard({ quiet: true });
      await loadLogStatus();
    } catch (error) {
      if (error.message === "Unauthorized") {
        showLogin("Session expired. Sign in again.");
      } else {
        showToast(error.message || "Triage failed.", "error");
      }
    } finally {
      button.disabled = false;
      button.textContent = "Run analysis now";
    }
  }

  async function handleRefresh() {
    const loaded = await loadDashboard();
    if (loaded) {
      void loadRecentLogs();
      void loadLogStatus();
      void loadLlmStatus();
      if (!state.sse) {
        connectIncidentSse();
      }
      if (!state.logSse) {
        connectLogSse();
      }
    }
  }

  async function handleScenario(event) {
    const button = event.currentTarget;
    const scenario = button.dataset.scenario;
    if (!scenario) {
      return;
    }

    try {
      await api("/api/logs/scenario", {
        method: "POST",
        body: JSON.stringify({ scenario }),
      });
      showToast(`Scenario set to ${scenario}.`, "success");
      await loadLogStatus();
    } catch (error) {
      if (error.message === "Unauthorized") {
        showLogin("Session expired. Sign in again.");
      } else {
        showToast(error.message || "Cannot change scenario.", "error");
      }
    }
  }

  async function handlePause() {
    try {
      await api("/api/logs/pause", { method: "POST" });
      showToast("Log node paused.", "warn");
      await loadLogStatus();
    } catch (error) {
      if (error.message !== "Unauthorized") {
        showToast(error.message || "Cannot pause node.", "error");
      }
    }
  }

  async function handleResume() {
    try {
      await api("/api/logs/resume", { method: "POST" });
      showToast("Log node resumed.", "success");
      await loadLogStatus();
    } catch (error) {
      if (error.message !== "Unauthorized") {
        showToast(error.message || "Cannot resume node.", "error");
      }
    }
  }

  function handleForensicsFilter() {
    state.search = $("search").value.trim();
    state.severity = $("severity-filter").value;
    clearTimeout(state.searchTimer);
    state.searchTimer = setTimeout(renderForensics, 120);
  }

  function handleLogFilter() {
    state.logFilter = $("log-source").value;
    renderLogs();
  }

  function handleAutoScroll() {
    state.autoScroll = $("log-autoscroll").checked;
    if (state.autoScroll) {
      renderLogs();
    }
  }

  function handleLogPause() {
    state.logsPaused = $("log-pause-display").checked;
    if (!state.logsPaused) {
      void loadRecentLogs();
    }
  }

  function handleLogClear() {
    state.logs = [];
    renderLogs();
  }

  function bindEvents() {
    $("login-form").addEventListener("submit", handleLogin);
    $("logout-btn").addEventListener("click", handleLogout);
    $("trigger-btn").addEventListener("click", handleTrigger);
    $("refresh-btn").addEventListener("click", handleRefresh);
    $("search").addEventListener("input", handleForensicsFilter);
    $("severity-filter").addEventListener("change", handleForensicsFilter);
    $("log-source").addEventListener("change", handleLogFilter);
    $("log-autoscroll").addEventListener("change", handleAutoScroll);
    $("log-pause-display").addEventListener("change", handleLogPause);
    $("log-clear").addEventListener("click", handleLogClear);
    $("node-pause").addEventListener("click", handlePause);
    $("node-resume").addEventListener("click", handleResume);
    for (const button of document.querySelectorAll("[data-scenario]")) {
      button.addEventListener("click", handleScenario);
    }
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden && canCallApi()) {
        void loadDashboard({ quiet: true });
        void loadLogStatus();
      }
    });
  }

  async function boot() {
    bindEvents();
    const loaded = await loadDashboard({ quiet: true });
    if (loaded) {
      connectIncidentSse();
      connectLogSse();
      void loadRecentLogs();
      void loadLogStatus();
      void loadLlmStatus();
    } else if ($("login-view").classList.contains("hidden")) {
      showLogin("Cannot reach the API. Check that the backend is running.");
    }

    state.logStatusTimer = setInterval(() => {
      if (!document.hidden) {
        void loadLogStatus();
      }
    }, 2_000);

    state.refreshTimer = setInterval(() => {
      if (!document.hidden && canCallApi()) {
        void loadDashboard({ quiet: true });
        void loadLlmStatus();
      }
    }, 30_000);
  }

  document.addEventListener("DOMContentLoaded", boot);
})();
