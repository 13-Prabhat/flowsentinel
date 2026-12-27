/* FlowSentinel Offline Analyst Dashboard Controller
 * Reference: FlowSentinel SRS v1.0 Section 5.11 (FR-UI-01..05) & NFR-USE-04.
 * Zero external network/CDN dependencies.
 */

(function () {
  "use strict";

  const state = {
    alerts: [],
    selectedAlertId: null,
    timerId: null,
  };

  function el(id) {
    return document.getElementById(id);
  }

  function escapeHtml(raw) {
    if (raw === null || raw === undefined) return "";
    return String(raw)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function authHeaders() {
    const tokenInput = el("token-input");
    const token = tokenInput ? tokenInput.value.trim() : "";
    return token ? { Authorization: "Bearer " + token } : {};
  }

  async function apiGet(path) {
    const resp = await fetch(path, { headers: authHeaders() });
    if (!resp.ok) {
      throw new Error("HTTP " + resp.status);
    }
    return resp.json();
  }

  function renderStats(stats, totalAlerts) {
    el("stat-packets").textContent = (stats.packets_read || 0).toLocaleString();
    el("stat-flows").textContent = (stats.active_flows || 0).toLocaleString();
    el("stat-alerts").textContent = (totalAlerts || 0).toLocaleString();
    el("stat-dropped").textContent = (stats.dropped || 0).toLocaleString();
    renderTypeChart(stats.alerts_by_type || {});
  }

  function renderTypeChart(alertsByType) {
    const container = el("chart-container");
    const entries = Object.entries(alertsByType);
    if (!entries.length) {
      container.innerHTML = '<p class="muted">No alert volume recorded in window.</p>';
      return;
    }

    const maxVal = Math.max(1, ...entries.map((e) => e[1]));
    const barsHtml = entries
      .map(([type, count]) => {
        const pct = Math.max(4, Math.round((count / maxVal) * 100));
        return (
          '<div style="margin-bottom:8px;">' +
          '<div style="display:flex;justify-content:space-between;font-size:0.85rem;">' +
          "<span>" + escapeHtml(type) + "</span>" +
          "<span>" + escapeHtml(count) + "</span>" +
          "</div>" +
          '<div style="background:#334155;height:10px;border-radius:4px;overflow:hidden;">' +
          '<div style="background:#38bdf8;width:' + pct + '%;height:100%;"></div>' +
          "</div>" +
          "</div>"
        );
      })
      .join("");
    container.innerHTML = barsHtml;
  }

  function renderTopTalkers(alerts) {
    const tbody = el("top-talkers-tbody");
    const counts = new Map();
    for (const a of alerts) {
      counts.set(a.src_ip, (counts.get(a.src_ip) || 0) + 1);
    }
    const sorted = Array.from(counts.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 8);

    if (!sorted.length) {
      tbody.innerHTML = '<tr><td colspan="2" class="muted">No active talkers.</td></tr>';
      return;
    }
    tbody.innerHTML = sorted
      .map(
        ([ip, cnt]) =>
          "<tr><td><code>" + escapeHtml(ip) + "</code></td><td>" + cnt + "</td></tr>"
      )
      .join("");
  }

  function renderAlertsTable(alerts) {
    const tbody = el("alerts-tbody");
    if (!alerts.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="muted">No matching alerts found.</td></tr>';
      return;
    }

    tbody.innerHTML = alerts
      .map((a) => {
        const sev = escapeHtml(a.severity || "low");
        const target = a.dst_port ? escapeHtml(a.dst_ip) + ":" + escapeHtml(a.dst_port) : escapeHtml(a.dst_ip);
        const selClass = a.id === state.selectedAlertId ? "selected" : "";
        return (
          '<tr tabindex="0" class="' + selClass + '" data-alert-id="' + escapeHtml(a.id) + '">' +
          "<td>" + escapeHtml(a.timestamp) + "</td>" +
          "<td><code>" + escapeHtml(a.type) + "</code></td>" +
          '<td><span class="badge sev-' + sev + '">' + sev + "</span></td>" +
          "<td><code>" + escapeHtml(a.src_ip) + "</code></td>" +
          "<td><code>" + target + "</code></td>" +
          "<td>" + escapeHtml(a.detector) + "</td>" +
          "<td>" + escapeHtml(a.suppressed_count || 0) + "</td>" +
          "</tr>"
        );
      })
      .join("");

    for (const row of tbody.querySelectorAll("tr[data-alert-id]")) {
      const idVal = Number(row.getAttribute("data-alert-id"));
      row.addEventListener("click", () => selectAlert(idVal));
      row.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          selectAlert(idVal);
        }
      });
    }
  }

  async function selectAlert(alertId) {
    state.selectedAlertId = alertId;
    renderAlertsTable(state.alerts);
    const panel = el("detail-panel");
    const alert = state.alerts.find((a) => a.id === alertId);
    if (!alert) return;

    const reasonsHtml = (alert.reasons || [])
      .map((r) => "<li>" + escapeHtml(r) + "</li>")
      .join("");

    let flowHtml = '<p class="muted">Host-window rule alert (no single flow attached).</p>';
    if (alert.flow_id) {
      try {
        const flow = await apiGet("/flows/" + encodeURIComponent(alert.flow_id));
        flowHtml =
          '<div class="kv-grid">' +
          '<span class="kv-key">Duration:</span><span>' + escapeHtml(flow.f_duration_s) + " s</span>" +
          '<span class="kv-key">Pkts (F/B):</span><span>' + escapeHtml(flow.f_pkts_fwd) + " / " + escapeHtml(flow.f_pkts_bwd) + "</span>" +
          '<span class="kv-key">Bytes (F/B):</span><span>' + escapeHtml(flow.f_bytes_fwd) + " / " + escapeHtml(flow.f_bytes_bwd) + "</span>" +
          '<span class="kv-key">SYN / RST:</span><span>' + escapeHtml(flow.f_syn) + " / " + escapeHtml(flow.f_rst) + "</span>" +
          "</div>";
      } catch (_err) {
        flowHtml = '<p class="muted">Flow ID: <code>' + escapeHtml(alert.flow_id) + "</code> (not in active memory cache).</p>";
      }
    }

    panel.innerHTML =
      '<div class="kv-grid">' +
      '<span class="kv-key">Alert ID:</span><span>#' + escapeHtml(alert.id) + "</span>" +
      '<span class="kv-key">Type:</span><span><code>' + escapeHtml(alert.type) + "</code></span>" +
      '<span class="kv-key">Detector:</span><span>' + escapeHtml(alert.detector) +
      (alert.score !== null && alert.score !== undefined ? " (score: " + escapeHtml(alert.score) + ")" : "") +
      "</span>" +
      '<span class="kv-key">Source:</span><span><code>' + escapeHtml(alert.src_ip) + "</code></span>" +
      '<span class="kv-key">Destination:</span><span><code>' + escapeHtml(alert.dst_ip) +
      (alert.dst_port ? ":" + escapeHtml(alert.dst_port) : "") + "</code></span>" +
      "</div>" +
      '<h3 style="margin:14px 0 6px 0;font-size:0.9rem;">Plain-Language Reasons</h3>' +
      '<ul class="reason-list">' + (reasonsHtml || "<li>No reason provided</li>") + "</ul>" +
      '<h3 style="margin:14px 0 6px 0;font-size:0.9rem;">Flow Summary</h3>' +
      flowHtml;
  }

  async function refreshAll() {
    const sev = el("filter-severity").value;
    const type = el("filter-type").value;
    const qs = new URLSearchParams({ limit: "100", offset: "0" });
    if (sev) qs.set("severity", sev);
    if (type) qs.set("type", type);

    try {
      const [stats, alertsResp] = await Promise.all([
        apiGet("/stats"),
        apiGet("/alerts?" + qs.toString()),
      ]);
      state.alerts = alertsResp.items || [];
      renderStats(stats, alertsResp.total || state.alerts.length);
      renderAlertsTable(state.alerts);
      renderTopTalkers(state.alerts);
      el("status-text").textContent = "Updated " + new Date().toLocaleTimeString();
    } catch (err) {
      el("status-text").textContent = "Error: " + err.message;
    }
  }

  function scheduleRefresh() {
    if (state.timerId !== null) {
      clearInterval(state.timerId);
      state.timerId = null;
    }
    const intervalMs = Number(el("refresh-select").value || 0);
    if (intervalMs > 0) {
      state.timerId = setInterval(refreshAll, intervalMs);
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    el("refresh-btn").addEventListener("click", refreshAll);
    el("filter-severity").addEventListener("change", refreshAll);
    el("filter-type").addEventListener("change", refreshAll);
    el("refresh-select").addEventListener("change", scheduleRefresh);
    refreshAll();
    scheduleRefresh();
  });
})();
