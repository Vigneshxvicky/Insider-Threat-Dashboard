(() => {
  const $ = (id) => document.getElementById(id);

  const els = {
    wsStatus: $("wsStatus"),
    clock: $("clock"),

    sbTotal: $("sbTotalAlerts"),
    sbOpen: $("sbOpenAlerts"),

    mTotal: $("mTotal"),
    mOpen: $("mOpen"),
    mLow: $("mLow"),
    mMed: $("mMed"),
    mHigh: $("mHigh"),
    mCrit: $("mCrit"),

    alertsTable: $("alertsTable"),
    alertsAllTable: $("alertsAllTable"),

    dashboardLog: $("dashboardLog"),
    liveLog: $("liveLog"),

    refreshAlerts: $("refreshAlerts"),
    clearLogs: $("clearLogs"),
    logMode: $("logMode"),
    logFilter: $("logFilter"),

    alertDetails: $("alertDetails"),
    alertDetailsBody: $("alertDetailsBody"),
    alertRemediation: $("alertRemediation"),
    closeAlertDetails: $("closeAlertDetails"),
  };

  const state = {
    ws: null,
    connected: false,
    alerts: [],
    logLines: [],
    maxLogLines: 800,
    autoScroll: true,
    logFilter: "",
  };

  const remediationByRule = {
    "win.security.audit_log_cleared": {
      title: "Security audit log cleared",
      steps: [
        "Confirm who cleared the logs and why (change ticket / admin action).",
        "Collect volatile evidence immediately (running processes, network connections).",
        "Check for other defense-evasion indicators (disabled logging, deleted artifacts).",
        "Restrict admin privileges; rotate admin credentials if suspicious.",
      ],
    },
    "win.security.failed_logon_burst": {
      title: "Possible brute force / password spraying",
      steps: [
        "Identify the source IP and block/limit at firewall/VPN if malicious.",
        "Force password reset for the targeted account(s) if needed.",
        "Enable MFA and review conditional access policies.",
        "Review successful logons after the burst (4624) for compromise.",
      ],
    },
    "win.security.privileged_logon": {
      title: "Privileged logon indicator",
      steps: [
        "Verify the user and session are expected (admin task / maintenance window).",
        "Review what actions occurred after the privileged logon (new services, scheduled tasks, policy changes).",
        "If unexpected: isolate host, collect triage artifacts, rotate privileged creds.",
      ],
    },
    "win.system.service_install": {
      title: "New service installed",
      steps: [
        "Inspect the service name and binary path; verify publisher/signature.",
        "If suspicious: stop/disable service and quarantine the binary.",
        "Check for persistence (Run keys, scheduled tasks) and lateral movement.",
      ],
    },
    "win.security.powershell_suspicious": {
      title: "Suspicious PowerShell command line",
      steps: [
        "Capture the full command line and parent process chain.",
        "Check for download/execution behavior (network connections, new files).",
        "If malicious: isolate host, block IOCs, and rotate impacted credentials.",
      ],
    },
    "win.powershell.suspicious": {
      title: "Suspicious PowerShell activity",
      steps: [
        "Review script block/module logs for encoded or obfuscated content.",
        "Search for persistence and staged payloads on disk.",
        "Hunt for same pattern across endpoints.",
      ],
    },
    "win.security.sensitive_file_offhours": {
      title: "Sensitive file accessed off-hours",
      steps: [
        "Validate the user’s business need and timing.",
        "Review file access scope and any outbound transfers.",
        "If suspicious: disable account temporarily and start investigation.",
      ],
    },
    "win.security.sensitive_file_burst": {
      title: "Mass access to sensitive files",
      steps: [
        "Identify which files were accessed and from which host.",
        "Check for compression/exfil tools (7zip, rar, cloud sync).",
        "Contain the endpoint and preserve evidence.",
      ],
    },
    "sysmon.process.powershell_suspicious": {
      title: "Sysmon suspicious PowerShell",
      steps: [
        "Review the command line and hashes; block known-bad hashes.",
        "Check network destinations and downloaded payloads.",
        "Contain host if behavior indicates active compromise.",
      ],
    },
  };

  function fmtTime(ts) {
    try {
      const d = new Date(ts);
      return d.toLocaleString();
    } catch {
      return String(ts);
    }
  }

  function badge(sev) {
    const s = String(sev || "medium").toLowerCase();
    return `<span class="badge ${s}">${s.toUpperCase()}</span>`;
  }

  function setWsStatus(ok, text) {
    if (!els.wsStatus) return;
    els.wsStatus.textContent = text;
    els.wsStatus.style.borderColor = ok ? "rgba(61,220,151,0.35)" : "rgba(255,107,107,0.35)";
    els.wsStatus.style.background = ok ? "rgba(61,220,151,0.10)" : "rgba(255,107,107,0.08)";
  }

  async function fetchJSON(url) {
    const r = await fetch(url, { headers: { "Accept": "application/json" } });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return await r.json();
  }

  function renderStats(stats) {
    if (!stats) return;

    const by = stats.by_severity || {};
    const total = stats.total_alerts ?? 0;
    const open = stats.open_alerts ?? 0;

    if (els.sbTotal) els.sbTotal.textContent = total;
    if (els.sbOpen) els.sbOpen.textContent = open;

    if (els.mTotal) els.mTotal.textContent = total;
    if (els.mOpen) els.mOpen.textContent = open;
    if (els.mLow) els.mLow.textContent = by.low ?? 0;
    if (els.mMed) els.mMed.textContent = by.medium ?? 0;
    if (els.mHigh) els.mHigh.textContent = by.high ?? 0;
    if (els.mCrit) els.mCrit.textContent = by.critical ?? 0;
  }

  function renderAlertsTable(tableEl, alerts, limit) {
    if (!tableEl) return;
    const tbody = tableEl.querySelector("tbody");
    if (!tbody) return;

    const items = (alerts || []).slice(0, limit);
    tbody.innerHTML = items
      .map((a) => {
        const sev = String(a.severity || "medium");
        const risk = a.risk_score ?? "—";
        const status = a.status ?? "—";
        if (tableEl.id === "alertsTable") {
          return `
            <tr class="clickable-row" data-alert-id="${a.id}">
              <td>${fmtTime(a.ts)}</td>
              <td>${badge(sev)}</td>
              <td title="${a.rule || ""}">${(a.title || "—")}</td>
              <td>${a.user || "—"}</td>
              <td>${a.host || "—"}</td>
              <td>${risk}</td>
              <td><span class="pill subtle">${status}</span></td>
            </tr>
          `;
        }

        return `
          <tr class="clickable-row" data-alert-id="${a.id}">
            <td>${fmtTime(a.ts)}</td>
            <td>${badge(sev)}</td>
            <td class="muted">${a.rule || "—"}</td>
            <td>${a.title || "—"}</td>
            <td>${a.user || "—"}</td>
            <td>${a.host || "—"}</td>
            <td class="muted">${a.source_ip || "—"}</td>
            <td class="muted">${a.technique || "—"}</td>
            <td>${risk}</td>
            <td><span class="pill subtle">${status}</span></td>
          </tr>
        `;
      })
      .join("");
  }

  function appendLogLine(container, line) {
    if (!container) return;

    const div = document.createElement("div");
    div.className = "logline";
    div.textContent = line;
    container.appendChild(div);

    // trim DOM for performance
    while (container.childNodes.length > 600) {
      container.removeChild(container.firstChild);
    }

    if (state.autoScroll) {
      container.scrollTop = container.scrollHeight;
    }
  }

  function normalizeFilter(text) {
    return String(text || "")
      .trim()
      .toLowerCase()
      .split(/\s+/)
      .filter(Boolean);
  }

  function lineMatchesFilter(line, tokens) {
    if (!tokens || tokens.length === 0) return true;
    const hay = String(line || "").toLowerCase();
    for (const t of tokens) {
      if (!hay.includes(t)) return false;
    }
    return true;
  }

  function renderLogFromBuffer() {
    const container = els.liveLog;
    if (!container) return;
    const tokens = normalizeFilter(state.logFilter);
    container.innerHTML = "";
    for (const line of state.logLines) {
      if (lineMatchesFilter(line, tokens)) {
        appendLogLine(container, line);
      }
    }
  }

  function renderAlertDetails(alert) {
    if (!els.alertDetails || !els.alertDetailsBody || !els.alertRemediation) return;
    if (!alert) return;

    els.alertDetails.hidden = false;

    const rows = [
      ["Time", fmtTime(alert.ts)],
      ["Severity", String(alert.severity || "—").toUpperCase()],
      ["Rule", alert.rule || "—"],
      ["Title", alert.title || "—"],
      ["User", alert.user || "—"],
      ["Host", alert.host || "—"],
      ["Source IP", alert.source_ip || "—"],
      ["Technique", alert.technique || "—"],
      ["Action", alert.action || "—"],
      ["Risk score", String(alert.risk_score ?? "—")],
      ["Status", alert.status || "—"],
      ["Alert ID", alert.id || "—"],
    ];

    els.alertDetailsBody.innerHTML = rows
      .map(([k, v]) => `<div class="row"><div class="k">${k}</div><div class="v">${String(v)}</div></div>`)
      .join("");

    const rem = remediationByRule[alert.rule];
    if (rem) {
      els.alertRemediation.innerHTML = `
        <div class="row"><div class="k">Remediation</div><div class="v">${rem.title}</div></div>
        ${rem.steps
          .map((s) => `<div class="row"><div class="k">Step</div><div class="v">${s}</div></div>`)
          .join("")}
      `;
    } else {
      els.alertRemediation.innerHTML = `
        <div class="row"><div class="k">Remediation</div><div class="v">No playbook mapped for this rule yet.</div></div>
        <div class="row"><div class="k">Next</div><div class="v">Add a mapping in remediationByRule (app.js) for: ${alert.rule || "(unknown rule)"}</div></div>
      `;
    }
  }

  function hideAlertDetails() {
    if (!els.alertDetails) return;
    els.alertDetails.hidden = true;
  }

  function connectWS() {
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}/ws/events`);
    state.ws = ws;

    setWsStatus(false, "Connecting…");

    ws.onopen = () => {
      state.connected = true;
      setWsStatus(true, "Live");
      // keep alive ping
      setInterval(() => {
        if (ws.readyState === WebSocket.OPEN) ws.send("ping");
      }, 15000);
    };

    ws.onclose = () => {
      state.connected = false;
      setWsStatus(false, "Reconnecting…");
      setTimeout(connectWS, 1200);
    };

    ws.onerror = () => {
      state.connected = false;
      setWsStatus(false, "Disconnected");
    };

    ws.onmessage = (ev) => {
      let msg;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }

      const type = msg.type;
      const payload = msg.payload || {};

      if (type === "hello") {
        if (els.logMode) {
          els.logMode.textContent = payload.demo_mode ? "Demo mode" : "Live mode";
        }
      }

      if (type === "log_snapshot") {
        const lines = payload.lines || [];
        // render snapshot quickly
        const target = els.liveLog || els.dashboardLog;
        if (target) {
          // refresh buffers
          state.logLines = (lines || []).slice(-state.maxLogLines);

          if (els.liveLog) {
            renderLogFromBuffer();
          }
          if (els.dashboardLog) {
            els.dashboardLog.innerHTML = "";
            for (const l of state.logLines.slice(-120)) appendLogLine(els.dashboardLog, l);
          }
        }
      }

      if (type === "log") {
        const line = payload.line;
        if (!line) return;

        state.logLines.push(line);
        if (state.logLines.length > state.maxLogLines) {
          state.logLines = state.logLines.slice(-state.maxLogLines);
        }

        const tokens = normalizeFilter(state.logFilter);

        if (els.dashboardLog && window.SOC_PAGE === "dashboard") {
          appendLogLine(els.dashboardLog, line);
        }
        if (els.liveLog && window.SOC_PAGE === "logs") {
          if (lineMatchesFilter(line, tokens)) {
            appendLogLine(els.liveLog, line);
          }
        }
      }

      if (type === "alert") {
        const alert = payload;
        if (!alert || !alert.id) return;

        // unshift into local state
        state.alerts.unshift(alert);
        state.alerts = state.alerts.slice(0, 300);

        if (els.alertsTable && window.SOC_PAGE === "dashboard") {
          renderAlertsTable(els.alertsTable, state.alerts, 12);
        }
        if (els.alertsAllTable && window.SOC_PAGE === "alerts") {
          renderAlertsTable(els.alertsAllTable, state.alerts, 200);
        }

        // refresh stats lazily
        scheduleStats();
      }
    };
  }

  let statsTimer = null;
  function scheduleStats() {
    if (statsTimer) return;
    statsTimer = setTimeout(async () => {
      statsTimer = null;
      try {
        const stats = await fetchJSON("/api/stats");
        renderStats(stats);
      } catch {
        // ignore
      }
    }, 400);
  }

  async function initialLoad() {
    try {
      const [stats, alerts] = await Promise.all([
        fetchJSON("/api/stats"),
        fetchJSON("/api/alerts?limit=200"),
      ]);
      renderStats(stats);
      state.alerts = alerts || [];

      if (els.alertsTable && window.SOC_PAGE === "dashboard") {
        renderAlertsTable(els.alertsTable, state.alerts, 12);
      }
      if (els.alertsAllTable && window.SOC_PAGE === "alerts") {
        renderAlertsTable(els.alertsAllTable, state.alerts, 200);
      }
    } catch {
      // ignore
    }
  }

  function setupUI() {
    if (els.refreshAlerts) {
      els.refreshAlerts.addEventListener("click", () => initialLoad());
    }

    if (els.clearLogs) {
      els.clearLogs.addEventListener("click", () => {
        if (els.liveLog) els.liveLog.innerHTML = "";
      });
    }

    if (els.logFilter) {
      els.logFilter.addEventListener("input", (e) => {
        state.logFilter = String(e.target.value || "");
        renderLogFromBuffer();
      });
    }

    if (els.closeAlertDetails) {
      els.closeAlertDetails.addEventListener("click", () => hideAlertDetails());
    }

    const logBox = els.liveLog;
    if (logBox) {
      logBox.addEventListener("scroll", () => {
        const atBottom = logBox.scrollHeight - logBox.scrollTop - logBox.clientHeight < 40;
        state.autoScroll = atBottom;
      });
    }

    // clock
    if (els.clock) {
      setInterval(() => {
        els.clock.textContent = new Date().toLocaleTimeString();
      }, 500);
    }
  }

  function installAlertRowClickHandlers() {
    const tables = [els.alertsTable, els.alertsAllTable].filter(Boolean);
    for (const t of tables) {
      t.addEventListener("click", (ev) => {
        const tr = ev.target.closest("tr");
        if (!tr) return;
        const id = tr.getAttribute("data-alert-id");
        if (!id) return;
        const found = state.alerts.find((a) => a.id === id);
        if (found) renderAlertDetails(found);
      });
    }
  }

  // boot
  setupUI();
  initialLoad();
  connectWS();
  installAlertRowClickHandlers();

  // periodic stats refresh for "realtime feel"
  setInterval(() => scheduleStats(), 3500);
})();
