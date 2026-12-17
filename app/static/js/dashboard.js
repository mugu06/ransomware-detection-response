"use strict";

const REFRESH_INTERVAL = 5000;
const EVENTS_PER_PAGE = 10;
const ALERTS_PER_PAGE = 10;

const state = {
  events: [],
  currentEventPage: 1,
  currentAlertPage: 1,
  alertTotalPages: 1,
  refreshing: false,
  currentIncidentPage: 1,
  incidentTotalPages: 1,
  currentReportPage: 1,
  reportTotalPages: 1,
  eventTotalPages: 1,

  reportPageSize: 10,
  eventPageSize: 10,
  alertPageSize: 10,
  incidentPageSize: 10,

  appliedFilters: {
    events: {
      search: "",
      eventType: "ALL",
      startDate: "",
      endDate: "",
    },
    alerts: {
      level: "",
      status: "",
      startDate: "",
      endDate: "",
    },
    incidents: {
      level: "",
      status: "",
      startDate: "",
      endDate: "",
    },
    reports: {
      format: "",
      startDate: "",
      endDate: "",
    },
  },
};

const $ = (id) => document.getElementById(id);

async function apiRequest(url, options = {}) {
  const response = await fetch(url, {
    cache: "no-store",
    ...options,
  });

  if (!response.ok) {
    let detail = `HTTP ${response.status}`;

    try {
      const body = await response.json();
      detail = body.detail || detail;
    } catch (_) {}

    throw new Error(detail);
  }

  return response.json();
}

function showMessage(message, visible = true) {
  const element = $("dashboard-message");
  element.textContent = message;
  element.classList.toggle("visible", visible);
}

function setPill(id, text, type = "") {
  const element = $(id);
  element.textContent = text;
  element.className = `pill ${type}`;
}

function setEmptyRow(id, columns, message) {
  const body = $(id);
  body.replaceChildren();

  const row = document.createElement("tr");
  const cell = document.createElement("td");

  cell.colSpan = columns;
  cell.className = "empty";
  cell.textContent = message;

  row.appendChild(cell);
  body.appendChild(row);
}

function addCell(row, value) {
  const cell = document.createElement("td");
  cell.textContent =
    value === null || value === undefined ? "--" : String(value);

  row.appendChild(cell);
  return cell;
}

function formatDate(value) {
  if (!value) return "--";

  const date = new Date(value);

  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
}

function formatBytes(value) {
  if (value === null || value === undefined) return "--";

  const bytes = Number(value);

  if (!Number.isFinite(bytes)) return "--";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;

  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function levelClass(level) {
  const normalized = String(level).toUpperCase();

  if (normalized === "CRITICAL") return "red";
  if (normalized === "WARNING") return "yellow";

  return "green";
}

function pillClass(value) {
  if (
    value === true ||
    value === "Active" ||
    value === "Running" ||
    value === "Connected" ||
    value === "Enabled"
  ) {
    return "good";
  }

  if (
    value === false ||
    value === "Inactive" ||
    value === "Stopped" ||
    value === "Disabled"
  ) {
    return "bad";
  }

  return "warning";
}

/* THREAT METRICS */

function updateStatus(data) {
  const score = Number(data.score ?? 0);
  const level = String(
    data.threat_level ?? data.level ?? "UNKNOWN",
  ).toUpperCase();

  $("threat-level").textContent = level;
  $("threat-level").className = `metric-value ${levelClass(level)}`;

  $("threat-score").textContent =
    `${Number.isFinite(score) ? score.toFixed(0) : "--"} / 100`;

  $("score-fill").style.width = `${Math.max(0, Math.min(100, score))}%`;

  $("score-fill").style.background =
    level === "CRITICAL"
      ? "var(--red)"
      : level === "WARNING"
        ? "var(--yellow)"
        : "var(--green)";

  $("modifications").textContent = data.modifications ?? "--";
  $("renames").textContent = data.renames ?? "--";

  $("entropy").textContent = Number(data.entropy ?? 0).toFixed(2);

  $("cpu-spike").textContent = `${Number(data.cpu_spike ?? 0).toFixed(2)}%`;

  $("unknown-processes").textContent = data.unknown_process ?? "--";

  const explanations = {
    NORMAL: "No elevated threat score reported.",
    WARNING: "Suspicious activity requires investigation.",
    CRITICAL: "Critical activity detected. Review incidents and evidence.",
  };

  $("threat-explanation").textContent =
    explanations[level] || "Threat classification unavailable.";

  $("last-updated").textContent = new Date().toLocaleTimeString();
}

/* MONITORING STATUS */

function updateMonitoring(health, settings) {
  const fileRunning = health.file_monitor_running;
  const processRunning = health.process_monitor_running;
  const simulation = settings.simulation_mode;

  setPill(
    "api-status",
    health.status === "healthy" ? "Connected" : "Unhealthy",
    health.status === "healthy" ? "good" : "bad",
  );

  setPill(
    "file-status",
    fileRunning === true
      ? "Running"
      : fileRunning === false
        ? "Stopped"
        : "Unknown",
    pillClass(
      fileRunning === true
        ? "Running"
        : fileRunning === false
          ? "Stopped"
          : "Unknown",
    ),
  );

  setPill(
    "process-status",
    processRunning === true
      ? "Running"
      : processRunning === false
        ? "Stopped"
        : "Unknown",
    pillClass(
      processRunning === true
        ? "Running"
        : processRunning === false
          ? "Stopped"
          : "Unknown",
    ),
  );

  setPill(
    "simulation-status",
    simulation ? "Enabled" : "Disabled",
    simulation ? "good" : "bad",
  );

  const allRunning = fileRunning === true && processRunning === true;

  $("monitoring-status").textContent = allRunning
    ? "ACTIVE"
    : fileRunning === false || processRunning === false
      ? "INACTIVE"
      : "UNKNOWN";

  $("monitoring-status").className =
    `metric-value ${allRunning ? "green" : "yellow"}`;

  $("sidebar-monitor-label").textContent = allRunning
    ? "Monitoring active"
    : "Monitoring status unknown";

  const dot = document.querySelector(".status-dot");
  dot.style.background = allRunning ? "var(--green)" : "var(--yellow)";
}

/* FILE EVENTS */

function buildEventsUrl() {
  const params = new URLSearchParams({
    page: String(state.currentEventPage),
    page_size: String(state.eventPageSize),
  });

  const search = $("event-search").value.trim();
  const eventType = $("event-filter").value;
  const startDate = $("event-start-date").value;
  const endDate = $("event-end-date").value;

  if (search) params.set("search", search);
  if (eventType && eventType !== "ALL") {
    params.set("event_type", eventType);
  }
  if (startDate) params.set("start_date", startDate);
  if (endDate) params.set("end_date", endDate);

  return `/events?${params.toString()}`;
}

async function loadEvents() {
  try {
    const data = await apiRequest(buildEventsUrl());
    updateEvents(data);
  } catch (error) {
    showMessage(`Could not load file events: ${error.message}`);
  }
}

function updateEvents(data) {
  const events = Array.isArray(data.events) ? data.events : [];
  const pagination = data.pagination || {};

  state.currentEventPage = pagination.page || 1;
  state.eventTotalPages = pagination.total_pages || 1;

  $("event-count").textContent =
    `${pagination.total_records || 0} matching events`;

  $("events-page-info").textContent =
    `Page ${state.currentEventPage} of ${state.eventTotalPages}`;

  $("events-previous").disabled = state.currentEventPage <= 1;
  $("events-next").disabled = state.currentEventPage >= state.eventTotalPages;

  const body = $("events-table");
  body.replaceChildren();

  if (!events.length) {
    setEmptyRow("events-table", 5, "No matching file events.");
    return;
  }

  events.forEach((event) => {
    const row = document.createElement("tr");

    const eventCell = addCell(row, "");
    const badge = document.createElement("span");

    const eventType = String(event.event_type || "").toLowerCase();

    badge.className = `event-badge ${eventType}`;
    badge.textContent = event.event_type || "--";

    eventCell.appendChild(badge);

    addCell(row, event.file_path || event.new_path || "--");
    addCell(row, Number(event.entropy ?? 0).toFixed(2));
    addCell(row, formatBytes(event.file_size));
    addCell(row, formatDate(event.timestamp));

    body.appendChild(row);
  });
}


function addSeverityBadge(row, level) {
  const cell = document.createElement("td");
  const badge = document.createElement("span");

  const severity = String(level || "NORMAL").toUpperCase();

  badge.className = `severity-badge severity-${severity.toLowerCase()}`;
  badge.textContent = severity;

  cell.appendChild(badge);
  row.appendChild(cell);
}

/* ALERTS */

function updateAlerts(data) {
  const alerts = Array.isArray(data.alerts) ? data.alerts : [];
  const pagination = data.pagination || {};

  state.currentAlertPage = pagination.page || 1;
  state.alertTotalPages = pagination.total_pages || 1;

  $("alerts-page-info").textContent =
    `Page ${state.currentAlertPage} of ${state.alertTotalPages} ` +
    `(${pagination.total_records || 0} alerts)`;

  $("alerts-previous").disabled = state.currentAlertPage <= 1;
  $("alerts-next").disabled = state.currentAlertPage >= state.alertTotalPages;

  const body = $("alerts-table");
  body.replaceChildren();

  if (!alerts.length) {
    setEmptyRow("alerts-table", 6, "No matching security alerts.");
    return;
  }

  alerts.forEach((alert) => {
    const row = document.createElement("tr");

    addSeverityBadge(row, alert.level);
    addCell(row, alert.message);
    addCell(row, alert.score);
    addCell(row, alert.status);
    addCell(row, alert.incident_id ?? "--");
    addCell(row, formatDate(alert.timestamp));

    body.appendChild(row);
  });
}

function buildAlertsUrl() {
  const params = new URLSearchParams({
    page: String(state.currentAlertPage),
    page_size: String(state.alertPageSize),
  });

  const level = $("alert-level-filter").value;
  const status = $("alert-status-filter").value;
  const startDate = $("alert-start-date").value;
  const endDate = $("alert-end-date").value;

  if (level) params.set("level", level);
  if (status) params.set("status", status);
  if (startDate) params.set("start_date", startDate);
  if (endDate) params.set("end_date", endDate);

  return `/alerts?${params.toString()}`;
}

async function loadAlerts() {
  try {
    const data = await apiRequest(buildAlertsUrl());
    updateAlerts(data);
  } catch (error) {
    showMessage(`Could not load security alerts: ${error.message}`);
  }
}

/* INCIDENTS */

function buildIncidentsUrl() {
  const params = new URLSearchParams({
    page: String(state.currentIncidentPage),
    page_size: String(state.incidentPageSize),
  });

  const level = $("incident-level-filter").value;
  const status = $("incident-status-filter").value;
  const startDate = $("incident-start-date").value;
  const endDate = $("incident-end-date").value;

  if (level) params.set("level", level);
  if (status) params.set("status", status);
  if (startDate) params.set("start_date", startDate);
  if (endDate) params.set("end_date", endDate);

  return `/incidents?${params.toString()}`;
}


async function closeIncident(incidentId, button) {
  const confirmed = window.confirm(
    `Are you sure you want to close incident #${incidentId}?`
  );

  if (!confirmed) {
    return;
  }

  button.disabled = true;
  button.textContent = "Closing...";

  try {
    const result = await apiRequest(
      `/incidents/${incidentId}/close`,
      {
        method: "PATCH",
      }
    );

    showMessage(result.message || "Incident closed successfully.");

    await loadIncidents();
  } catch (error) {
    showMessage(`Could not close incident: ${error.message}`);
    button.disabled = false;
    button.textContent = "Close Incident";
  }
}

async function loadIncidents() {
  try {
    const data = await apiRequest(buildIncidentsUrl());
    updateIncidents(data);
  } catch (error) {
    showMessage(`Could not load incidents: ${error.message}`);
  }
}


function buildReportsUrl() {
  const params = new URLSearchParams({
    page: String(state.currentReportPage),
    page_size: String(state.reportPageSize),
  });

  const format = $("report-format-filter").value;
  const startDate = $("report-start-date").value;
  const endDate = $("report-end-date").value;

  if (format) params.set("format", format);
  if (startDate) params.set("start_date", startDate);
  if (endDate) params.set("end_date", endDate);

  return `/reports?${params.toString()}`;
}

async function loadReports() {
  try {
    const data = await apiRequest(buildReportsUrl());
    updateReports(data);
  } catch (error) {
    showMessage(`Could not load reports: ${error.message}`);
  }
}

function updateIncidents(data) {
  const incidents = Array.isArray(data.incidents) ? data.incidents : [];

  const pagination = data.pagination || {};

  state.currentIncidentPage = pagination.page || 1;
  state.incidentTotalPages = pagination.total_pages || 1;

  $("incidents-page-info").textContent =
    `Page ${state.currentIncidentPage} of ${state.incidentTotalPages} ` +
    `(${pagination.total_records || 0} incidents)`;

  $("incidents-previous").disabled = state.currentIncidentPage <= 1;

  $("incidents-next").disabled =
    state.currentIncidentPage >= state.incidentTotalPages;

  const body = $("incidents-table");
  body.replaceChildren();

  if (!incidents.length) {
    setEmptyRow("incidents-table", 7, "No matching incidents found.");
    return;
  }

  incidents.forEach((incident) => {
    const row = document.createElement("tr");

    addCell(row, incident.id);
    addSeverityBadge(row, incident.level);
    addCell(row, incident.score);
    addCell(row, incident.description);
    addCell(row, incident.status);
    addCell(row, formatDate(incident.timestamp));

    const actionCell = document.createElement("td");

    if (String(incident.status).toUpperCase() === "OPEN") {
      const closeButton = document.createElement("button");

      closeButton.type = "button";
      closeButton.className = "button incident-close-button";
      closeButton.textContent = "CLOSE INCIDENT";
      closeButton.dataset.incidentId = incident.id;

      actionCell.appendChild(closeButton);
    } else {
      const closedLabel = document.createElement("span");

      closedLabel.className = "incident-closed-label";
      closedLabel.textContent = "✓ CLOSED";

      actionCell.appendChild(closedLabel);
    }

    row.appendChild(actionCell);
    body.appendChild(row);
  });
}

/* REPORTS */

function updateReports(data) {
  const reports = Array.isArray(data.reports) ? data.reports : [];
  const pagination = data.pagination || {};

  state.currentReportPage = pagination.page || 1;
  state.reportTotalPages = pagination.total_pages || 1;

  $("reports-page-info").textContent =
    `Page ${state.currentReportPage} of ${state.reportTotalPages} ` +
    `(${pagination.total_records || 0} reports)`;

  $("reports-previous").disabled = state.currentReportPage <= 1;

  $("reports-next").disabled =
    state.currentReportPage >= state.reportTotalPages;

  const body = $("reports-table");
  body.replaceChildren();

  if (!reports.length) {
    setEmptyRow("reports-table", 5, "No generated reports found.");
    return;
  }

  reports.forEach((report) => {
    const row = document.createElement("tr");

    addCell(row, report.name);
    addCell(row, String(report.format || "").toUpperCase());
    addCell(row, formatBytes(report.size_bytes));
    addCell(row, formatDate(report.modified_at));

    const actionCell = document.createElement("td");
    const link = document.createElement("a");

    link.className = "download-link";
    link.href = `/reports/download/${encodeURIComponent(report.name)}`;
    link.textContent = "Download";
    link.setAttribute("download", report.name);

    actionCell.appendChild(link);
    row.appendChild(actionCell);
    body.appendChild(row);
  });
}

/* REFRESH */

async function refreshDashboard() {
  if (state.refreshing) return;

  state.refreshing = true;
  $("refresh-button").disabled = true;

  try {
    const [health, status, settings] = await Promise.all([
      apiRequest("/health"),
      apiRequest("/status"),
      apiRequest("/settings"),
    ]);

    updateStatus(status);
    updateMonitoring(health, settings);
    await loadEvents();
    await loadAlerts();
    await loadReports();
    await loadIncidents();

    $("connection").textContent = "● Connected";
    $("connection").style.color = "var(--green)";

    showMessage("Dashboard data refreshed.", false);
  } catch (error) {
    $("connection").textContent = "● Connection error";
    $("connection").style.color = "var(--red)";

    showMessage(`Could not refresh dashboard: ${error.message}`);
  } finally {
    state.refreshing = false;
    $("refresh-button").disabled = false;
  }
}

/* MANUAL SCAN */

async function runManualScan() {
  const button = $("scan-button");

  button.disabled = true;
  button.textContent = "Scanning...";

  try {
    const result = await apiRequest("/scan", {
      method: "POST",
    });

    showMessage(result.message || "Manual scan completed.");
    await refreshDashboard();
  } catch (error) {
    showMessage(`Manual scan failed: ${error.message}`);
  } finally {
    button.disabled = false;
    button.textContent = "Run Manual Scan";
  }
}

/* NAVIGATION */

function setupNavigation() {
  const links = document.querySelectorAll(".navigation .nav-link[href^='#']");

  function setActiveLink(selectedLink) {
    links.forEach((link) => {
      link.classList.toggle("active", link === selectedLink);
    });
  }

  links.forEach((link) => {
    link.addEventListener("click", (event) => {
      event.preventDefault();

      const targetId = link.getAttribute("href");
      const target = document.querySelector(targetId);

      if (!target) return;

      // Immediately highlight the selected menu item.
      setActiveLink(link);

      // Move the page to the selected section.
      target.scrollIntoView({
        behavior: "smooth",
        block: "start",
      });

      // Update the browser URL.
      history.replaceState(null, "", targetId);
    });
  });

  // Set the correct active item when the dashboard first loads.
  const initialLink = [...links].find(
    (link) => link.getAttribute("href") === location.hash,
  );

  setActiveLink(initialLink || links[0]);
}

/* START */

document.addEventListener("DOMContentLoaded", () => {
  $("refresh-button").addEventListener("click", refreshDashboard);
  $("scan-button").addEventListener("click", runManualScan);
  $("incidents-table").addEventListener("click", (event) => {
    const button = event.target.closest("button[data-incident-id]");

    if (!button) {
      return;
    }

    const incidentId = button.dataset.incidentId;

    closeIncident(incidentId, button);
  });
  $("event-search").addEventListener("input", () => {
    state.currentEventPage = 1;
    loadEvents();
  });

  $("event-filter").addEventListener("change", () => {
    state.currentEventPage = 1;
    loadEvents();
  });

  $("event-page-size").addEventListener("change", () => {
    state.eventPageSize = Number($("event-page-size").value);
    state.currentEventPage = 1;
    loadEvents();
  });

  $("event-apply-filter").addEventListener("click", () => {
    const startDate = $("event-start-date").value;
    const endDate = $("event-end-date").value;

    if (startDate && endDate && startDate > endDate) {
      showMessage("Start date must be earlier than or equal to end date.");
      return;
    }

    state.currentEventPage = 1;
    loadEvents();
  });

  $("event-reset-filter").addEventListener("click", () => {
    $("event-search").value = "";
    $("event-filter").value = "ALL";
    $("event-start-date").value = "";
    $("event-end-date").value = "";

    state.currentEventPage = 1;
    loadEvents();
  });

  $("events-previous").addEventListener("click", () => {
    if (state.currentEventPage > 1) {
      state.currentEventPage--;
      loadEvents();
    }
  });

  $("events-next").addEventListener("click", () => {
    if (state.currentEventPage < state.eventTotalPages) {
      state.currentEventPage++;
      loadEvents();
    }
  });

  setupNavigation();
  refreshDashboard();

  setInterval(refreshDashboard, REFRESH_INTERVAL);
  /* ALERT FILTERS */
  $("alert-page-size").addEventListener("change", () => {
    state.alertPageSize = Number($("alert-page-size").value);
    state.currentAlertPage = 1;
    loadAlerts();
  });
  $("alert-apply-filter").addEventListener("click", () => {
    const startDate = $("alert-start-date").value;
    const endDate = $("alert-end-date").value;

    if (startDate && endDate && startDate > endDate) {
      showMessage("Start date must be earlier than or equal to end date.");
      return;
    }

    state.currentAlertPage = 1;
    loadAlerts();
  });

  $("alert-reset-filter").addEventListener("click", () => {
    $("alert-level-filter").value = "";
    $("alert-status-filter").value = "";
    $("alert-start-date").value = "";
    $("alert-end-date").value = "";

    state.currentAlertPage = 1;
    loadAlerts();
  });

  $("alerts-previous").addEventListener("click", () => {
    if (state.currentAlertPage > 1) {
      state.currentAlertPage--;
      loadAlerts();
    }
  });

  $("alerts-next").addEventListener("click", () => {
    if (state.currentAlertPage < state.alertTotalPages) {
      state.currentAlertPage++;
      loadAlerts();
    }
  });

  /* INCIDENT FILTERS */
  $("incident-page-size").addEventListener("change", () => {
    state.incidentPageSize = Number($("incident-page-size").value);
    state.currentIncidentPage = 1;
    loadIncidents();
  });

  $("incident-apply-filter").addEventListener("click", () => {
    const startDate = $("incident-start-date").value;
    const endDate = $("incident-end-date").value;

    if (startDate && endDate && startDate > endDate) {
      showMessage("Start date must be earlier than or equal to end date.");
      return;
    }

    state.currentIncidentPage = 1;
    loadIncidents();
  });

  $("incident-reset-filter").addEventListener("click", () => {
    $("incident-level-filter").value = "";
    $("incident-status-filter").value = "";
    $("incident-start-date").value = "";
    $("incident-end-date").value = "";

    state.currentIncidentPage = 1;
    loadIncidents();
  });

  $("incidents-previous").addEventListener("click", () => {
    if (state.currentIncidentPage > 1) {
      state.currentIncidentPage--;
      loadIncidents();
    }
  });

  $("incidents-next").addEventListener("click", () => {
    if (state.currentIncidentPage < state.incidentTotalPages) {
      state.currentIncidentPage++;
      loadIncidents();
    }
  });
  /* REPORT FILTERS AND PAGINATION */

  $("report-apply-filter").addEventListener("click", () => {
    const startDate = $("report-start-date").value;
    const endDate = $("report-end-date").value;

    if (startDate && endDate && startDate > endDate) {
      showMessage("Start date must be earlier than or equal to end date.");
      return;
    }

    state.currentReportPage = 1;
    loadReports();
  });

  $("report-reset-filter").addEventListener("click", () => {
    $("report-format-filter").value = "";
    $("report-start-date").value = "";
    $("report-end-date").value = "";

    state.currentReportPage = 1;
    loadReports();
  });

  $("report-page-size").addEventListener("change", () => {
    state.reportPageSize = Number($("report-page-size").value);
    state.currentReportPage = 1;
    loadReports();
  });

  $("reports-previous").addEventListener("click", () => {
    if (state.currentReportPage > 1) {
      state.currentReportPage--;
      loadReports();
    }
  });

  $("reports-next").addEventListener("click", () => {
    if (state.currentReportPage < state.reportTotalPages) {
      state.currentReportPage++;
      loadReports();
    }
  });
});
