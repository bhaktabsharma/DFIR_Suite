/**
 * DFIR Toolkit - RAM Capture Page
 * Fixed: removed wrong api.module.status call, fixed window.state → state
 */

window.ramCapture = (() => {
  let pollInterval = null;

  async function load() {
    const container = document.getElementById("page-ram_capture");
    container.innerHTML = buildPage();

    // Pre-fill case from active state
    const caseEl = document.getElementById("rc-case-id");
    if (caseEl && state.activeCase) caseEl.value = state.activeCase;

    // Pre-fill examiner from saved settings
    const examEl = document.getElementById("rc-examiner");
    if (examEl && state.settings?.examiner) examEl.value = state.settings.examiner;

    await loadPreflight();
    await loadMemInfo();
  }

  function buildPage() {
    return `
    <div class="page-header">
      <div><h1>🧠 RAM Capture</h1>
        <p class="page-sub">Safely capture live system memory. Requires Administrator privileges.</p></div>
    </div>
    <div class="alert alert-warning">⚖️ <strong>Legal Notice:</strong> Only capture RAM from systems you own or have explicit written authorization to examine.</div>

    <div class="cards-row">
      <div class="card flex-2">
        <div class="card-title">🔍 Pre-Capture Checklist</div>
        <div id="rc-preflight-loading" class="loading-text">Running checks…</div>
        <div id="rc-preflight" class="hidden"><div class="check-items" id="rc-check-items"></div></div>
      </div>
      <div class="card flex-1">
        <div class="card-title">💾 System Memory</div>
        <div id="rc-meminfo" class="meminfo-grid"></div>
      </div>
    </div>

    <div class="card mt-16">
      <div class="card-title">⚡ Start Capture</div>
      <div class="form-grid">
        <div class="form-group">
          <label>Case ID <span class="required">*</span></label>
          <input type="text" id="rc-case-id" placeholder="e.g. A1B2C3D4"/>
          <span class="hint">Select an active case from Cases page first.</span>
        </div>
        <div class="form-group">
          <label>Examiner Name <span class="required">*</span></label>
          <input type="text" id="rc-examiner" placeholder="Your full name"/>
        </div>
        <div class="form-group">
          <label>Capture Tool</label>
          <select id="rc-tool">
            <option value="auto">Auto-detect (recommended)</option>
            <option value="winpmem">WinPmem (Windows)</option>
            <option value="avml">AVML (Windows/Linux)</option>
            <option value="lime">LiME (Linux kernel module)</option>
            <option value="kcore">/proc/kcore (Linux fallback)</option>
          </select>
        </div>
        <div class="form-group">
          <label>Chain of Custody Notes</label>
          <input type="text" id="rc-notes" placeholder="Scene notes, warrant number, etc."/>
        </div>
      </div>
      <div class="mt-16">
        <button class="btn btn-primary" id="rc-start-btn" onclick="ramCapture.startCapture()">
          🧠 Start RAM Capture
        </button>
      </div>
    </div>

    <div class="card mt-16 hidden" id="rc-progress-card">
      <div class="card-title">⏳ Capture Progress</div>
      <div class="progress-status" id="rc-prog-status">Starting…</div>
      <div class="progress-bar-wrap mt-8"><div class="progress-bar-fill" id="rc-prog-bar" style="width:0%"></div></div>
      <div class="progress-stats-row mt-8">
        <span id="rc-prog-pct">0%</span>
        <span id="rc-prog-speed">— MB/s</span>
        <span id="rc-prog-eta">ETA: —</span>
      </div>
    </div>

    <div class="card mt-16 hidden" id="rc-result-card">
      <div class="card-title">✅ Capture Complete — Chain of Custody Record</div>
      <div id="rc-result-content"></div>
    </div>

    <div class="card mt-16 hidden" id="rc-processes-card">
      <div class="card-title">🔄 Top Processes at Time of Check</div>
      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>PID</th><th>Name</th><th>RAM (MB)</th><th>Status</th></tr></thead>
          <tbody id="rc-processes-body"></tbody>
        </table>
      </div>
    </div>`;
  }

  async function loadPreflight() {
    try {
      const data = await fetch("http://127.0.0.1:7731/api/ram_capture/check").then(r => r.json());
      document.getElementById("rc-preflight-loading").classList.add("hidden");
      document.getElementById("rc-preflight").classList.remove("hidden");

      const items = [
        {
          ok:    data.admin?.is_admin,
          label: "Administrator Privileges",
          note:  data.admin?.is_admin
            ? "Running as Administrator — OK"
            : "⚠️ No admin privileges — RAM capture will fail. Restart as Administrator.",
        },
        {
          ok:    Object.values(data.tools || {}).some(t => t.available),
          label: "Capture Tool Available",
          note:  Object.entries(data.tools || {})
            .filter(([, t]) => t.available).map(([k]) => k).join(", ") ||
            "No tool found — download WinPmem to backend/modules/ram_capture/tools/",
        },
        { ok: true, label: "Legal Authorization", note: "Accepted at launch" },
      ];

      document.getElementById("rc-check-items").innerHTML = items.map(i => `
        <div class="check-item">
          <span class="check-icon">${i.ok ? "✅" : "❌"}</span>
          <div>
            <div class="check-label">${i.label}</div>
            <div class="check-note">${esc(i.note)}</div>
          </div>
        </div>`).join("");

      // Show tool download links if none available
      const tools = data.tools || {};
      const toolsHtml = Object.entries(tools).map(([name, t]) => `
        <div class="tool-item ${t.available ? "tool-ok" : "tool-missing"}">
          <span>${t.available ? "✅" : "⬜"}</span>
          <div><strong>${esc(name)}</strong> — ${esc(t.description || "")}
          ${!t.available && t.url
            ? ` <a href="#" onclick="require('electron').shell.openExternal('${esc(t.url)}');return false;"
                style="color:var(--accent)">Download ↗</a>`
            : ""}</div>
        </div>`).join("");

      if (toolsHtml) {
        document.getElementById("rc-check-items").innerHTML +=
          `<div class="mt-16"><div class="section-title">Capture Tools</div>${toolsHtml}</div>`;
      }
    } catch (e) {
      const el = document.getElementById("rc-preflight-loading");
      if (el) el.textContent = "Pre-flight check failed: " + e.message;
    }
  }

  async function loadMemInfo() {
    try {
      const mem  = await fetch("http://127.0.0.1:7731/api/ram_capture/memory-info").then(r => r.json());
      const grid = document.getElementById("rc-meminfo");
      if (grid) {
        grid.innerHTML = `
          <div class="mem-item"><span class="mem-label">Total RAM</span><span class="mem-value">${mem.total_gb} GB</span></div>
          <div class="mem-item"><span class="mem-label">Available</span><span class="mem-value">${mem.available_gb} GB</span></div>
          <div class="mem-item"><span class="mem-label">Used</span><span class="mem-value">${mem.used_percent}%</span></div>
          <div class="mem-item"><span class="mem-label">Est. Dump Size</span><span class="mem-value">~${mem.expected_dump_size_gb} GB</span></div>
          <div class="mem-item"><span class="mem-label">Hostname</span><span class="mem-value">${esc(mem.hostname)}</span></div>
          <div class="mem-item"><span class="mem-label">OS</span><span class="mem-value">${esc(mem.os)}</span></div>`;
      }

      if (mem.top_processes?.length) {
        const card  = document.getElementById("rc-processes-card");
        const tbody = document.getElementById("rc-processes-body");
        if (card) card.classList.remove("hidden");
        if (tbody) {
          tbody.innerHTML = mem.top_processes.map(p => `
            <tr>
              <td class="mono">${p.pid}</td>
              <td><strong>${esc(p.name)}</strong></td>
              <td class="mono">${p.rss_mb}</td>
              <td><span class="badge badge-${p.status==="running"?"active":"info"}">${p.status}</span></td>
            </tr>`).join("");
        }
      }
    } catch {}
  }

  async function startCapture() {
    const caseId   = document.getElementById("rc-case-id")?.value.trim();
    const examiner = document.getElementById("rc-examiner")?.value.trim();
    const tool     = document.getElementById("rc-tool")?.value || "auto";
    const notes    = document.getElementById("rc-notes")?.value.trim() || "";

    if (!caseId || !examiner) {
      alert("Case ID and Examiner Name are required.");
      return;
    }

    if (!confirm(
      "⚠️  RAM Capture will acquire a full copy of system memory.\n\n" +
      "Confirm:\n• You have written authorization\n• Running as Administrator\n• Sufficient disk space\n\nProceed?"
    )) return;

    const btn = document.getElementById("rc-start-btn");
    if (btn) { btn.disabled = true; btn.textContent = "⏳ Capture running…"; }
    document.getElementById("rc-progress-card").classList.remove("hidden");

    try {
      // FIXED: Direct POST — no GET call before it
      const res = await fetch("http://127.0.0.1:7731/api/ram_capture/capture", {
        method:  "POST",
        headers: { "Content-Type": "application/json" },
        body:    JSON.stringify({ case_id: caseId, examiner, tool, notes }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      appLog(`RAM Capture started for case ${caseId}`, "info");
      startPolling(caseId);
    } catch (e) {
      if (btn) { btn.disabled = false; btn.textContent = "🧠 Start RAM Capture"; }
      appLog("RAM Capture failed: " + e.message, "error");
      alert("Failed to start capture:\n" + e.message);
    }
  }

  function startPolling(caseId) {
    if (pollInterval) clearInterval(pollInterval);
    pollInterval = setInterval(async () => {
      try {
        const data = await fetch(`http://127.0.0.1:7731/api/ram_capture/progress/${caseId}`)
          .then(r => r.json());
        updateProgress(data.progress || {});
        if (!data.running) {
          clearInterval(pollInterval);
          pollInterval = null;
          const btn = document.getElementById("rc-start-btn");
          if (btn) { btn.disabled = false; btn.textContent = "🧠 Start RAM Capture"; }
          showResult(data.result);
        }
      } catch {}
    }, 800);
  }

  function updateProgress(prog) {
    const pct = prog.percent || 0;
    const bar = document.getElementById("rc-prog-bar");
    if (bar) bar.style.width = pct + "%";
    const pctEl = document.getElementById("rc-prog-pct");
    if (pctEl) pctEl.textContent = pct + "%";
    const stEl = document.getElementById("rc-prog-status");
    if (stEl) stEl.textContent = prog.message || prog.status || "Running…";
    const spEl = document.getElementById("rc-prog-speed");
    if (spEl && prog.speed_mbps != null) spEl.textContent = prog.speed_mbps + " MB/s";
    const etEl = document.getElementById("rc-prog-eta");
    if (etEl) etEl.textContent = prog.eta_seconds > 0 ? `ETA: ${prog.eta_seconds}s` : "Finalizing…";
  }

  function showResult(result) {
    const card = document.getElementById("rc-result-card");
    if (!card) return;
    card.classList.remove("hidden");
    if (!result?.success) {
      document.getElementById("rc-result-content").innerHTML =
        `<div class="alert alert-error"><strong>Capture Failed:</strong> ${esc(result?.error || "Unknown error")}</div>`;
      appLog("RAM Capture failed: " + result?.error, "error");
      return;
    }
    appLog(`RAM Capture complete — ${result.size_gb} GB — SHA256: ${result.sha256?.slice(0,16)}…`, "success");
    document.getElementById("rc-result-content").innerHTML = `
      <div class="result-grid">
        <div class="result-row"><span class="result-label">Output File</span><span class="result-value mono">${esc(result.output_path)}</span></div>
        <div class="result-row"><span class="result-label">Size</span><span class="result-value">${result.size_gb} GB (${(result.size_bytes||0).toLocaleString()} bytes)</span></div>
        <div class="result-row"><span class="result-label">SHA256</span><span class="result-value mono hash-value">${esc(result.sha256)}</span></div>
        <div class="result-row"><span class="result-label">MD5</span><span class="result-value mono hash-value">${esc(result.md5)}</span></div>
        <div class="result-row"><span class="result-label">Tool Used</span><span class="result-value">${esc(result.tool_used)}</span></div>
        <div class="result-row"><span class="result-label">Evidence ID</span><span class="result-value mono">${esc(result.evidence_id || "—")}</span></div>
      </div>
      <div class="alert alert-success mt-16">✅ Dump acquired and hashed. Next: use RAM Analysis to analyze it.</div>`;
  }

  function esc(s) {
    return String(s ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/'/g,"&#39;");
  }

  return { load, startCapture };
})();
