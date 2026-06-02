/**
 * DFIR Toolkit - RAM Analysis Page
 * UI for memory dump analysis with full findings display.
 */

window.ramAnalysis = (() => {

  let currentJobId = null;
  let pollInterval = null;

  function buildPage() {
    return `
    <div class="page-header">
      <div>
        <h1>🔬 RAM Analysis</h1>
        <p class="page-sub">Analyze memory dumps to find processes, network connections, malware indicators, and forensic artifacts.</p>
      </div>
    </div>

    <div class="cards-row">
      <div class="card flex-1">
        <div class="card-title">⚙️ Analysis Engine</div>
        <div id="ra-engine-info" class="loading-text">Checking…</div>
      </div>
    </div>

    <!-- Analysis Form -->
    <div class="card mt-16">
      <div class="card-title">📂 Load Memory Dump</div>
      <div class="form-grid">
        <div class="form-group full-width">
          <label>Memory Dump File Path <span class="required">*</span></label>
          <div class="path-input">
            <input type="text" id="ra-dump-path" placeholder="e.g. evidence/A1B2C3D4/ram_captures/ram_dump_A1B2C3D4_20250101_120000.raw" />
            <button class="btn btn-sm btn-ghost" onclick="ramAnalysis.browseDump()">Browse…</button>
          </div>
          <span class="hint">Supports: .raw, .lime, .dmp, .mem formats. File must be from this case.</span>
        </div>
        <div class="form-group">
          <label>Case ID <span class="required">*</span></label>
          <input type="text" id="ra-case-id" placeholder="e.g. A1B2C3D4" />
        </div>
        <div class="form-group">
          <label>Examiner Name <span class="required">*</span></label>
          <input type="text" id="ra-examiner" placeholder="Your name" />
        </div>
        <div class="form-group">
          <label>OS Profile Hint</label>
          <select id="ra-profile">
            <option value="auto">Auto-detect</option>
            <option value="Win10x64">Windows 10 x64</option>
            <option value="Win11x64">Windows 11 x64</option>
            <option value="Win7SP1x64">Windows 7 SP1 x64</option>
            <option value="Linux">Linux</option>
          </select>
        </div>
      </div>
      <div class="mt-16">
        <button class="btn btn-primary" id="ra-start-btn" onclick="ramAnalysis.startAnalysis()">
          🔬 Start Analysis
        </button>
      </div>
    </div>

    <!-- Progress -->
    <div class="card mt-16 hidden" id="ra-progress-card">
      <div class="card-title">⏳ Analysis in Progress</div>
      <div class="progress-info">
        <div class="progress-status" id="ra-prog-status">Starting…</div>
        <div class="progress-bar-wrap">
          <div class="progress-bar-fill indeterminate" id="ra-prog-bar"></div>
        </div>
      </div>
    </div>

    <!-- Results Dashboard -->
    <div id="ra-results" class="hidden">
      <!-- Summary Banner -->
      <div class="card mt-16" id="ra-summary-card">
        <div class="card-title">📊 Analysis Summary</div>
        <div id="ra-summary-content"></div>
      </div>

      <!-- IOC / Suspicious Findings -->
      <div class="card mt-16">
        <div class="card-title">🚨 Suspicious Findings & IOCs</div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr><th>Severity</th><th>Type</th><th>Value</th><th>What It Means</th><th>How to Verify</th></tr>
            </thead>
            <tbody id="ra-ioc-body"></tbody>
          </table>
        </div>
      </div>

      <!-- Tabs for detail sections -->
      <div class="card mt-16">
        <div class="tab-bar" id="ra-tabs">
          <button class="tab active" data-tab="urls"     onclick="ramAnalysis.switchTab('urls')">🌐 URLs ({{url_count}})</button>
          <button class="tab"        data-tab="ips"      onclick="ramAnalysis.switchTab('ips')">📡 IP Addresses ({{ip_count}})</button>
          <button class="tab"        data-tab="paths"    onclick="ramAnalysis.switchTab('paths')">📁 File Paths</button>
          <button class="tab"        data-tab="registry" onclick="ramAnalysis.switchTab('registry')">🗝️ Registry Keys</button>
          <button class="tab"        data-tab="pe"       onclick="ramAnalysis.switchTab('pe')">⚙️ PE Headers</button>
          <button class="tab"        data-tab="strings"  onclick="ramAnalysis.switchTab('strings')">📝 Strings</button>
        </div>
        <div id="ra-tab-content" class="tab-content"></div>
      </div>
    </div>`;
  }

  let _result = null;

  async function load() {
    const container = document.getElementById("page-ram_analysis");
    container.innerHTML = buildPage();

    const raCaseEl = document.getElementById("ra-case-id");
    const raExamEl = document.getElementById("ra-examiner");
    if (raCaseEl && state?.activeCase)         raCaseEl.value = state.activeCase;
    if (raExamEl && state?.settings?.examiner) raExamEl.value = state.settings.examiner;

    // Check engine
    try {
      const vol = await fetch("http://127.0.0.1:7731/api/ram_analysis/volatility").then(r=>r.json());
      const el  = document.getElementById("ra-engine-info");
      if (el) {
        el.innerHTML = vol.available
          ? `<span class="text-success">✅ Volatility 3 installed (v${vol.version})</span><br><span class="hint">Full process/network/DLL analysis available.</span>`
          : `<span style="color:var(--warning)">⚠️ Volatility 3 not found — using built-in heuristic scanner.</span><br>
             <span class="hint">Install for deeper analysis: <code>pip install volatility3</code></span>`;
      }
    } catch {}
  }

  async function browseDump() {
    try {
      const result = await window.dfir?.openDialog({
        title:      "Select Memory Dump File",
        properties: ["openFile"],
        filters:    [{ name: "Memory Dumps", extensions: ["raw","lime","dmp","mem","bin"] }],
      });
      if (!result?.canceled && result?.filePaths?.length) {
        document.getElementById("ra-dump-path").value = result.filePaths[0];
      }
    } catch {}
  }

  async function startAnalysis() {
    const dumpPath = document.getElementById("ra-dump-path").value.trim();
    const caseId   = document.getElementById("ra-case-id").value.trim();
    const examiner = document.getElementById("ra-examiner").value.trim();
    const profile  = document.getElementById("ra-profile").value;

    if (!dumpPath || !caseId || !examiner) {
      alert("Please provide the dump path, case ID, and examiner name.");
      return;
    }

    const btn = document.getElementById("ra-start-btn");
    btn.disabled    = true;
    btn.textContent = "⏳ Analyzing…";

    document.getElementById("ra-progress-card").classList.remove("hidden");
    document.getElementById("ra-results").classList.add("hidden");

    try {
      const res  = await fetch("http://127.0.0.1:7731/api/ram_analysis/analyze", {
        method:  "POST",
        headers: {"Content-Type":"application/json"},
        body:    JSON.stringify({dump_path: dumpPath, case_id: caseId, examiner, profile}),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to start");

      currentJobId = data.job_id;
      appLog(`RAM Analysis started: ${data.job_id}`, "info");
      startPolling();

    } catch (e) {
      btn.disabled    = false;
      btn.textContent = "🔬 Start Analysis";
      appLog("RAM Analysis failed: " + e.message, "error");
      alert("Failed to start analysis:\n" + e.message);
    }
  }

  function startPolling() {
    if (pollInterval) clearInterval(pollInterval);
    pollInterval = setInterval(async () => {
      try {
        const encoded = encodeURIComponent(currentJobId);
        const data    = await fetch(`http://127.0.0.1:7731/api/ram_analysis/result/${encoded}`)
          .then(r => r.json());

        const statusEl = document.getElementById("ra-prog-status");
        if (statusEl) statusEl.textContent = data.progress?.message || "Analyzing…";

        if (!data.running) {
          clearInterval(pollInterval);
          document.getElementById("ra-progress-card").classList.add("hidden");
          const btn = document.getElementById("ra-start-btn");
          if (btn) { btn.disabled = false; btn.textContent = "🔬 Start Analysis"; }

          if (data.result) {
            _result = data.result;
            renderResults(data.result);
            appLog("RAM Analysis complete.", "success");
          }
        }
      } catch {}
    }, 1000);
  }

  function renderResults(r) {
    document.getElementById("ra-results").classList.remove("hidden");

    const summary = r.summary || {};
    renderSummary(summary);
    renderIOCs(r.suspicious || []);
    renderTabs(r);
  }

  function renderSummary(s) {
    const riskColor = {low:"var(--success)", medium:"var(--warning)", high:"var(--error)", critical:"var(--critical)"}[s.overall_risk] || "var(--text-sub)";
    document.getElementById("ra-summary-content").innerHTML = `
      <div class="summary-banner" style="border-left:4px solid ${riskColor}; padding:14px 18px; background:var(--bg-medium); border-radius:6px; margin-bottom:16px;">
        <div style="font-size:15px; font-weight:700; color:${riskColor}; text-transform:uppercase; margin-bottom:6px;">
          Risk Level: ${s.overall_risk?.toUpperCase() || "UNKNOWN"}
        </div>
        <div style="color:var(--text-sub); font-size:13px; line-height:1.6">${esc(s.executive_summary || "")}</div>
      </div>
      <div class="stats-row" style="grid-template-columns:repeat(6,1fr)">
        ${[
          ["🚨 Critical", s.critical_count || 0, "var(--critical)"],
          ["🔴 High",     s.high_count || 0,     "var(--error)"],
          ["🟡 Medium",   s.medium_count || 0,   "var(--warning)"],
          ["🔵 Low",      s.low_count || 0,      "#60a5fa"],
          ["🌐 URLs",     s.urls_found || 0,     "var(--text-sub)"],
          ["📡 IPs",      s.ips_found || 0,      "var(--text-sub)"],
        ].map(([label, val, color]) => `
          <div class="stat-card">
            <div class="stat-info">
              <div class="stat-value" style="color:${color}">${val}</div>
              <div class="stat-label">${label}</div>
            </div>
          </div>`).join("")}
      </div>
      <div class="hint mt-8">Engine: ${esc(s.engine || "builtin")} | PE Headers: ${s.pe_headers_found || 0} | Registry Suspicious: ${s.registry_sus || 0} | Crypto Markers: ${s.crypto_markers || 0}</div>`;
  }

  function renderIOCs(suspicious) {
    const tbody = document.getElementById("ra-ioc-body");
    if (!suspicious.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-row">No suspicious indicators detected.</td></tr>';
      return;
    }
    const sevClass = {critical:"badge-critical", high:"badge-error", medium:"badge-warning", low:"badge-info", info:"badge-info"};
    tbody.innerHTML = suspicious.map(item => `
      <tr>
        <td><span class="badge ${sevClass[item.severity] || 'badge-info'}">${item.severity}</span></td>
        <td class="mono">${esc(item.ioc_type)}</td>
        <td class="mono" style="max-width:200px;overflow:hidden;text-overflow:ellipsis" title="${esc(item.value)}">${esc(String(item.value).slice(0,60))}</td>
        <td style="max-width:220px;font-size:11px;color:var(--text-sub)">${esc(item.what || "")}</td>
        <td style="font-size:11px;color:var(--text-dim)">${esc(item.how_verify || "")}</td>
      </tr>`).join("");
  }

  function renderTabs(r) {
    // Update tab counts
    const tabBar = document.getElementById("ra-tabs");
    if (tabBar) {
      const urlC = r.url_artifacts?.count || 0;
      const ipC  = r.ip_artifacts?.count  || 0;
      tabBar.innerHTML = tabBar.innerHTML
        .replace("{{url_count}}", urlC)
        .replace("{{ip_count}}", ipC);
    }
    switchTab("urls");
  }

  function switchTab(tab) {
    document.querySelectorAll(".tab").forEach(t => t.classList.toggle("active", t.dataset.tab === tab));
    const r = _result;
    if (!r) return;

    const content = document.getElementById("ra-tab-content");
    if (!content) return;

    switch (tab) {
      case "urls":
        renderListTab(content, "URLs Found in Memory",
          r.url_artifacts?.urls || [], r.url_artifacts?.suspicious || [], "url");
        break;
      case "ips":
        renderListTab(content, "IP Addresses Found",
          r.ip_artifacts?.all_ips || [], r.ip_artifacts?.suspicious || [], "ip");
        break;
      case "paths":
        renderListTab(content, "Windows Paths Found",
          r.path_artifacts?.paths || [], r.path_artifacts?.suspicious || [], "path");
        break;
      case "registry":
        renderListTab(content, "Registry Keys Found",
          r.registry_hints?.keys || [], r.registry_hints?.suspicious || [], "key");
        break;
      case "pe":
        const pe = r.pe_artifacts || {};
        content.innerHTML = `
          <div class="info-text">
            <strong>${pe.mz_header_count || 0}</strong> MZ headers found &mdash;
            <strong>${pe.valid_pe_count || 0}</strong> valid PE executables identified.
          </div>
          <div class="hint mt-8">${esc(pe.forensic_note || "")}</div>
          <div class="table-wrap mt-16">
            <table class="data-table">
              <thead><tr><th>Offset</th><th>Finding</th><th>Note</th></tr></thead>
              <tbody>${(pe.suspicious_pes || []).map(p => `
                <tr>
                  <td class="mono">${esc(p.offset)}</td>
                  <td>${esc(p.finding)}</td>
                  <td style="color:var(--warning)">${esc(p.note)}</td>
                </tr>`).join("") || '<tr><td colspan="3" class="empty-row">No suspicious PE headers.</td></tr>'}
              </tbody>
            </table>
          </div>`;
        break;
      case "strings":
        const st = r.strings || {};
        content.innerHTML = `
          <div class="info-text">
            <strong>${st.ascii_count || 0}</strong> ASCII strings &mdash;
            <strong>${st.unicode_count || 0}</strong> Unicode strings extracted.
          </div>
          <div style="margin-top:14px;display:grid;grid-template-columns:1fr 1fr;gap:16px">
            <div>
              <div class="section-title">Sample ASCII Strings (first 50)</div>
              <div class="string-list">${(st.sample_ascii || []).map(s => `<div class="string-item mono">${esc(s)}</div>`).join("")}</div>
            </div>
            <div>
              <div class="section-title">Sample Unicode Strings</div>
              <div class="string-list">${(st.sample_unicode || []).map(s => `<div class="string-item mono">${esc(s)}</div>`).join("")}</div>
            </div>
          </div>`;
        break;
    }
  }

  function renderListTab(container, title, items, suspicious, field) {
    const susSet  = new Set(suspicious.map(s => s[field] || s.url || s.ip || s.path || s.key));
    container.innerHTML = `
      <div class="info-text"><strong>${items.length}</strong> ${title.toLowerCase()} found. ${suspicious.length} flagged as suspicious.</div>
      <div class="table-wrap mt-16">
        <table class="data-table">
          <thead><tr><th>Value</th><th>Suspicious?</th></tr></thead>
          <tbody>${items.slice(0,200).map(item => `
            <tr>
              <td class="mono" style="max-width:500px;overflow:hidden;text-overflow:ellipsis">${esc(item)}</td>
              <td>${susSet.has(item) ? '<span class="badge badge-warning">⚠️ Flagged</span>' : '<span style="color:var(--text-dim)">—</span>'}</td>
            </tr>`).join("") || '<tr><td colspan="2" class="empty-row">No items found.</td></tr>'}
          </tbody>
        </table>
      </div>`;
  }

  function esc(s) {
    return String(s ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
  }

  return { load, startAnalysis, browseDump, switchTab };

})();
