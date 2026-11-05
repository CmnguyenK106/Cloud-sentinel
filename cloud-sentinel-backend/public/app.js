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
    refreshTimer: null,
    searchTimer: null,
    toastTimer: null,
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
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  }

  function severityClass(severity) {
    return `sev-${String(severity || "unknown").toLowerCase()}`;
  }

  function isAlert(severity) {
    return severity === "HIGH" || severity === "CRITICAL";
  }

  function setConnection(mode) {
    const labels = {
      online: "Live",
      reconnecting: "Reconnecting",
      offline: "Offline",
    };
    const connection = $("connection");
    if (!connection) {
      return;
    }
    connection.className = `connection ${mode}`;
    setText("connection-label", labels[mode] || mode);
    setText("footer-status", labels[mode] || mode);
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

  function showLogin(message) {
    state.authRequired = true;
    state.authenticated = false;
    $("login-view").classList.remove("hidden");
    $("app-view").classList.add("hidden");
    $("logout-btn").classList.add("hidden");
    setConnection("offline");
    disconnectSse();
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

  function disconnectSse() {
    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }
  }

  function connectSse() {
    if (typeof EventSource === "undefined") {
      setConnection("reconnecting");
      return;
    }

    disconnectSse();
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

  async function loadLlmStatus() {
    try {
      const status = await api("/api/llm/status");
      setText("llm-node-status", status.reachable ? "Online" : "Offline");
      setText(
        "llm-node-model",
        `${valueOr(status.model, "unknown model")} · ${valueOr(status.latency_ms, "--")} ms`,
      );
      const card = $("llm-node-status")?.closest(".metric");
      if (card) {
        card.title = `${valueOr(status.base_url_host, "unknown host")} · ${formatTime(status.checked_at)}`;
      }
    } catch (error) {
      if (error.message !== "Unauthorized") {
        setText("llm-node-status", "Unknown");
        setText("llm-node-model", error.message || "Status check failed");
      }
    }
  }

  async function handleLogin(event) {
    event.preventDefault();
    const input = $("token");
    const button = $("login-btn");
    const token = input.value.trim();
    if (!token) {
      setText("login-error", "Enter an API token.");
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
        connectSse();
        void loadLlmStatus();
        showToast("Signed in.", "success");
      }
    } catch (error) {
      setText(
        "login-error",
        error.message === "Unauthorized"
          ? "Invalid API token."
          : error.message || "Sign in failed.",
      );
    } finally {
      button.disabled = false;
    }
  }

  async function handleLogout() {
    disconnectSse();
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
      void loadLlmStatus();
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
      void loadLlmStatus();
      if (!state.sse) {
        connectSse();
      }
    }
  }

  function handleFilterChange() {
    state.search = $("search").value.trim();
    state.severity = $("severity-filter").value;
    clearTimeout(state.searchTimer);
    state.searchTimer = setTimeout(renderForensics, 120);
  }

  function bindEvents() {
    $("login-form").addEventListener("submit", handleLogin);
    $("logout-btn").addEventListener("click", handleLogout);
    $("trigger-btn").addEventListener("click", handleTrigger);
    $("refresh-btn").addEventListener("click", handleRefresh);
    $("search").addEventListener("input", handleFilterChange);
    $("severity-filter").addEventListener("change", handleFilterChange);
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden && state.sse) {
        void loadDashboard({ quiet: true });
      }
    });
  }

  async function boot() {
    bindEvents();
    const loaded = await loadDashboard({ quiet: true });
    if (loaded) {
      connectSse();
      void loadLlmStatus();
    } else if ($("login-view").classList.contains("hidden")) {
      showLogin("Cannot reach the API. Check that the backend is running.");
    }

    state.refreshTimer = setInterval(() => {
      if (!document.hidden) {
        void loadDashboard({ quiet: true });
        void loadLlmStatus();
      }
    }, 30_000);
  }

  document.addEventListener("DOMContentLoaded", boot);
})();
