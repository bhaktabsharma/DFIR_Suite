/**
 * DFIR Toolkit — Timeline, Evidence Viewer, Hash Checker, Settings (Stage 6)
 */

// ════════════════════════════════════════════════════════════════════
// TIMELINE PAGE
// ════════════════════════════════════════════════════════════════════
window.timelinePage = (() => {
  let _entries = [];

  async function load() {
    const p = document.getElementById("page-timeline");
    p.innerHTML = `
    <div class="page-header">
      <div><h1>⏱️ Case Timeline</h1>
        <p class="page-sub">Unified forensic timeline — all events, acquisitions, and artifact timestamps in chronological order.</p></div>
      <div class="flex gap-8">
        <button class="btn btn-ghost" onclick="timelinePage.exportCsv()">⬇ Export CSV</button>
        <button class="btn btn-primary" onclick="timelinePage.load()">↻ Refresh</button>
      </div>
    </div>

    <div class="cards-row">
      <div class="card flex-1"><div class="card-title">📌 Active Case</div>
        <div id="tl-case-info" class="info-text">No active case. Select a case first.</div></div>
      <div class="card flex-1"><div class="card-title">📊 Timeline Stats</div>
        <div id="tl-stats" class="info-text">—</div></div>
    </div>

    <!-- Filters -->
    <div class="card mt-16">
      <div class="card-title">🔍 Filter Timeline</div>
      <div class="form-grid">
        <div class="form-group"><label>Severity</label>
          <select id="tl-filter-sev" onchange="timelinePage.applyFilter()">
            <option value="">All</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select></div>
        <div class="form-group"><label>Module</label>
          <select id="tl-filter-mod" onchange="timelinePage.applyFilter()">
            <option value="">All modules</option>
            <option value="ram_capture">RAM Capture</option>
            <option value="ram_analysis">RAM Analysis</option>
            <option value="disk_imaging">Disk Imaging</option>
            <option value="disk_analysis">Disk Analysis</option>
            <option value="data_recovery">Data Recovery</option>
            <option value="data_carving">Data Carving</option>
            <option value="reporting">Reporting</option>
            <option value="evidence_acquisition">Evidence</option>
          </select></div>
        <div class="form-group"><label>Search</label>
          <input type="text" id="tl-search" placeholder="Search descriptions, artifacts…" oninput="timelinePage.applyFilter()"/></div>
        <div class="form-group"><label>Type</label>
          <select id="tl-filter-type" onchange="timelinePage.applyFilter()">
            <option value="">All types</option>
            <option value="acquisition">Acquisition</option>
            <option value="action">Examiner Action</option>
            <option value="ioc">IOC Finding</option>
            <option value="disk_artifact">Disk Artifact</option>
          </select></div>
      </div>
    </div>

    <!-- Timeline -->
    <div class="card mt-16">
      <div class="card-title">📋 Events <span id="tl-count" style="color:var(--text-dim);font-weight:400"></span></div>
      <div id="tl-loading" class="loading-text" style="padding:20px">Select an active case to build timeline…</div>
      <div id="tl-list" class="timeline-list hidden"></div>
    </div>`;

    if (state?.activeCase) {
      await buildTimeline(state.activeCase);
    }
  }

  async function buildTimeline(caseId) {
    const loading = document.getElementById("tl-loading");
    const list    = document.getElementById("tl-list");
    if (loading) loading.textContent = "Building timeline…";
    if (list) list.classList.add("hidden");

    try {
      const caseData = await fetch(`${BASE}/cases/${caseId}`).then(r=>r.json());
      const el = document.getElementById("tl-case-info");
      if (el) el.innerHTML = `<strong>${esc(caseData.name)}</strong><br><span class="mono" style="font-size:11px">${esc(caseId)}</span>`;

      const result = await fetch(`${BASE}/timeline/build`, {
        method:"POST", headers:{"Content-Type":"application/json"},
        body: JSON.stringify({case_id: caseId})
      }).then(r=>r.json());

      _entries = result.entries || [];

      // Stats
      const s = result.stats || {};
      const statsEl = document.getElementById("tl-stats");
      if (statsEl) statsEl.innerHTML = `
        <strong>${_entries.length}</strong> events &nbsp;|&nbsp;
        ${s.date_range_start||"—"} → ${s.date_range_end||"—"}<br>
        <span style="color:var(--error)">🔴 ${s.by_severity?.high||0} high</span> &nbsp;
        <span style="color:var(--warning)">🟡 ${s.by_severity?.medium||0} medium</span> &nbsp;
        <span style="color:var(--text-dim)">⚪ ${s.by_severity?.info||0} info</span>`;

      applyFilter();
      appLog(`Timeline built: ${_entries.length} events for case ${caseId}`, "success");
    } catch(e) {
      if (loading) loading.textContent = "Failed to build timeline: " + e.message;
      appLog("Timeline build failed: " + e.message, "error");
    }
  }

  function applyFilter() {
    const sev    = document.getElementById("tl-filter-sev")?.value  || "";
    const mod    = document.getElementById("tl-filter-mod")?.value  || "";
    const search = (document.getElementById("tl-search")?.value  || "").toLowerCase();
    const type   = document.getElementById("tl-filter-type")?.value || "";

    const filtered = _entries.filter(e => {
      if (sev    && e.severity !== sev)                                   return false;
      if (mod    && e.module   !== mod)                                   return false;
      if (type   && e.type     !== type)                                  return false;
      if (search && !`${e.description}${e.artifact}`.toLowerCase().includes(search)) return false;
      return true;
    });

    const countEl = document.getElementById("tl-count");
    if (countEl) countEl.textContent = `(${filtered.length} of ${_entries.length})`;

    renderTimeline(filtered);
  }

  function renderTimeline(entries) {
    const loading = document.getElementById("tl-loading");
    const list    = document.getElementById("tl-list");
    if (!list) return;

    if (!entries.length) {
      if (loading) { loading.textContent = "No events match the current filter."; loading.classList.remove("hidden"); }
      list.classList.add("hidden");
      return;
    }
    if (loading) loading.classList.add("hidden");
    list.classList.remove("hidden");

    const sevColor = {critical:"var(--critical)",high:"var(--error)",medium:"var(--warning)",low:"var(--success)",info:"var(--text-dim)",action:"var(--text-dim)"};
    const typeIcon = {acquisition:"📦",action:"👤",ioc:"🚨",disk_artifact:"💽",unknown:"📋"};

    list.innerHTML = entries.map((e,i) => {
      const color = sevColor[e.severity] || sevColor.info;
      const icon  = typeIcon[e.type] || "📋";
      const ts    = e.timestamp ? e.timestamp.replace("T"," ").slice(0,19) + " UTC" : "—";
      return `
      <div class="tl-entry" style="border-left-color:${color}">
        <div class="tl-ts">${esc(ts)}</div>
        <div class="tl-icon">${icon}</div>
        <div class="tl-body">
          <div class="tl-title">${esc(e.description || e.artifact || "")}</div>
          <div class="tl-meta">
            <span class="badge badge-${e.severity||'info'}" style="font-size:9px">${e.severity||'info'}</span>
            <span class="tl-tag">${esc(e.module||"")}</span>
            <span class="tl-tag">${esc(e.type||"")}</span>
            ${e.examiner ? `<span class="tl-tag">👤 ${esc(e.examiner)}</span>` : ""}
            ${e.artifact && e.artifact !== e.description ? `<span class="tl-artifact mono">${esc(String(e.artifact).slice(0,80))}</span>` : ""}
          </div>
        </div>
      </div>`;
    }).join("");
  }

  function exportCsv() {
    if (!_entries.length) { alert("No timeline data to export."); return; }
    const rows = [["Timestamp","Module","Type","Severity","Description","Artifact","Examiner"]];
    _entries.forEach(e => rows.push([
      e.timestamp||"", e.module||"", e.type||"", e.severity||"",
      (e.description||"").replace(/,/g,";"), (e.artifact||"").replace(/,/g,";"), e.examiner||""
    ]));
    const csv  = rows.map(r => r.map(v=>`"${v}"`).join(",")).join("\n");
    const blob = new Blob([csv], {type:"text/csv"});
    const url  = URL.createObjectURL(blob);
    const a    = document.createElement("a");
    a.href = url; a.download = `timeline_${state?.activeCase||"case"}.csv`;
    a.click(); URL.revokeObjectURL(url);
    appLog("Timeline exported to CSV", "success");
  }

  function esc(s){return String(s??"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");}
  return {load, exportCsv, applyFilter};
})();


// ════════════════════════════════════════════════════════════════════
// EVIDENCE VIEWER PAGE
// ════════════════════════════════════════════════════════════════════
window.evidencePage = (() => {
  async function load() {
    const p = document.getElementById("page-evidence");
    p.innerHTML = `
    <div class="page-header">
      <div><h1>🗂️ Evidence Viewer</h1>
        <p class="page-sub">Complete evidence inventory for the active case with chain-of-custody details and integrity verification.</p></div>
      <button class="btn btn-ghost" onclick="evidencePage.load()">↻ Refresh</button>
    </div>

    <div id="ev-no-case" class="card hidden">
      <div class="alert alert-warning">No active case selected. Go to Cases and click Activate on a case.</div>
    </div>

    <div id="ev-content" class="hidden">
      <div class="cards-row" id="ev-stats-row">
        <div class="stat-card"><div class="stat-icon">📦</div><div class="stat-info"><div class="stat-value" id="ev-count">0</div><div class="stat-label">Evidence Items</div></div></div>
        <div class="stat-card"><div class="stat-icon">💾</div><div class="stat-info"><div class="stat-value" id="ev-size">0 B</div><div class="stat-label">Total Size</div></div></div>
        <div class="stat-card"><div class="stat-icon">📋</div><div class="stat-info"><div class="stat-value" id="ev-logs">0</div><div class="stat-label">Audit Entries</div></div></div>
      </div>

      <!-- Hash verifier -->
      <div class="card mt-16">
        <div class="card-title">🔒 Integrity Verifier</div>
        <p class="info-text">Click <strong>Verify Hash</strong> on any evidence item to re-hash and confirm integrity.</p>
        <div id="ev-verify-result" class="hidden mt-8"></div>
      </div>

      <div class="card mt-16">
        <div class="card-title">📦 Evidence Items</div>
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr>
              <th>#</th><th>Name</th><th>Type</th><th>Examiner</th><th>Acquired</th>
              <th>Size</th><th>SHA256</th><th>Verify</th>
            </tr></thead>
            <tbody id="ev-table-body"></tbody>
          </table>
        </div>
      </div>
    </div>`;

    if (!state?.activeCase) {
      document.getElementById("ev-no-case").classList.remove("hidden");
      return;
    }
    document.getElementById("ev-content").classList.remove("hidden");
    await loadEvidence(state.activeCase);
  }

  async function loadEvidence(caseId) {
    try {
      const [items, caseData] = await Promise.all([
        fetch(`${BASE}/cases/${caseId}/evidence`).then(r=>r.json()),
        fetch(`${BASE}/cases/${caseId}`).then(r=>r.json()),
      ]);

      document.getElementById("ev-count").textContent = items.length;
      const totalSize = items.reduce((s,i)=>s+(i.size||0),0);
      document.getElementById("ev-size").textContent  = fmtBytes(totalSize);
      document.getElementById("ev-logs").textContent  = caseData.stats?.log_count || 0;

      const tbody = document.getElementById("ev-table-body");
      if (!items.length) {
        tbody.innerHTML = '<tr><td colspan="8" class="empty-row">No evidence items yet.</td></tr>';
        return;
      }
      tbody.innerHTML = items.map((ev, i) => `<tr>
        <td>${i+1}</td>
        <td><strong>${esc(ev.name)}</strong><br><span class="hint">${esc(ev.notes||"")}</span></td>
        <td><span class="badge badge-info">${esc(ev.type)}</span></td>
        <td>${esc(ev.examiner)}</td>
        <td class="mono">${fmtDate(ev.acquired_at)}</td>
        <td class="mono">${ev.size ? fmtBytes(ev.size) : "—"}</td>
        <td><div class="hash-value mono" style="font-size:10px;max-width:200px;overflow:hidden;text-overflow:ellipsis" title="${esc(ev.sha256||"")}">${esc((ev.sha256||"").slice(0,32))}${ev.sha256?"…":""}</div></td>
        <td>${ev.stored_path && ev.sha256 ?
          `<button class="btn btn-sm btn-ghost" onclick="evidencePage.verify('${esc(ev.stored_path)}','${esc(ev.sha256)}','${esc(ev.name)}')">🔒 Verify</button>` : "—"}</td>
      </tr>`).join("");
    } catch(e) {
      appLog("Failed to load evidence: " + e.message, "error");
    }
  }

  async function verify(path, sha256, name) {
    const resultEl = document.getElementById("ev-verify-result");
    if (!resultEl) return;
    resultEl.classList.remove("hidden");
    resultEl.innerHTML = `<div class="loading-text">Verifying hash of "${esc(name)}"…</div>`;

    try {
      const r = await fetch(`${BASE}/hash/verify`, {
        method:"POST", headers:{"Content-Type":"application/json"},
        body: JSON.stringify({file_path: path, expected_sha256: sha256})
      }).then(r=>r.json());

      resultEl.innerHTML = r.verified
        ? `<div class="alert alert-success">✅ Hash verified: <strong>${esc(name)}</strong><br>SHA256 matches — evidence integrity confirmed.</div>`
        : `<div class="alert alert-error">❌ HASH MISMATCH: <strong>${esc(name)}</strong><br>
             Expected: <code>${esc(sha256.slice(0,32))}…</code><br>
             Actual:   <code>${esc((r.actual_sha256||"").slice(0,32))}…</code><br>
             <strong>Evidence may have been modified or corrupted!</strong></div>`;
      appLog(`Hash verify ${r.verified?"PASS":"FAIL"}: ${name}`, r.verified?"success":"error");
    } catch(e) {
      resultEl.innerHTML = `<div class="alert alert-error">Verification failed: ${esc(e.message)}</div>`;
    }
  }

  function esc(s){return String(s??"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");}
  function fmtBytes(b){if(!b)return"0 B";const u=["B","KB","MB","GB","TB"];let i=0;while(b>=1024&&i<4){b/=1024;i++;}return b.toFixed(1)+" "+u[i];}
  function fmtDate(s){try{return new Date(s).toLocaleString();}catch{return s||"—";}}
  return {load, verify};
})();


// ════════════════════════════════════════════════════════════════════
// HASH CHECKER PAGE
// ════════════════════════════════════════════════════════════════════
window.hashChecker = (() => {
  async function load() {
    const p = document.getElementById("page-hash_checker");
    p.innerHTML = `
    <div class="page-header">
      <div><h1>🔒 Hash Checker</h1>
        <p class="page-sub">Compute SHA256 + MD5 hashes for any file, or verify evidence integrity against a known hash.</p></div>
    </div>

    <div class="cards-row">
      <!-- Compute -->
      <div class="card flex-1">
        <div class="card-title">📊 Compute Hash</div>
        <div class="form-group">
          <label>File Path <span class="required">*</span></label>
          <div class="path-input">
            <input type="text" id="hc-path" placeholder="Full path to file…"/>
            <button class="btn btn-sm btn-ghost" onclick="hashChecker.browse()">Browse…</button>
          </div>
        </div>
        <div class="form-group mt-8">
          <label>Case ID (optional)</label>
          <input type="text" id="hc-case" placeholder="Associate with case"/>
        </div>
        <div class="mt-16"><button class="btn btn-primary" onclick="hashChecker.computeHash()">🔒 Compute Hash</button></div>
        <div id="hc-compute-result" class="hidden mt-16"></div>
      </div>

      <!-- Verify -->
      <div class="card flex-1">
        <div class="card-title">✅ Verify Integrity</div>
        <div class="form-group">
          <label>File Path <span class="required">*</span></label>
          <div class="path-input">
            <input type="text" id="hc-verify-path" placeholder="Full path to file…"/>
            <button class="btn btn-sm btn-ghost" onclick="hashChecker.browseVerify()">Browse…</button>
          </div>
        </div>
        <div class="form-group mt-8">
          <label>Expected SHA256 <span class="required">*</span></label>
          <input type="text" id="hc-expected" placeholder="64-character hex hash"/>
        </div>
        <div class="mt-16"><button class="btn btn-primary" onclick="hashChecker.verifyHash()">✅ Verify</button></div>
        <div id="hc-verify-result" class="hidden mt-16"></div>
      </div>
    </div>

    <!-- Hash Registry -->
    <div class="card mt-16">
      <div class="card-title">📚 Recent Hash Registry</div>
      <p class="info-text">All computed hashes are permanently recorded for chain-of-custody.</p>
      <div class="table-wrap mt-16">
        <table class="data-table">
          <thead><tr><th>File</th><th>SHA256</th><th>MD5</th><th>Size</th><th>Time</th></tr></thead>
          <tbody id="hc-registry-body"><tr><td colspan="5" class="empty-row">No hashes computed yet.</td></tr></tbody>
        </table>
      </div>
    </div>`;

    if (state?.activeCase) document.getElementById("hc-case").value = state.activeCase;
    await loadRegistry();
  }

  async function browse() {
    try {
      const r = await window.dfir?.openDialog({title:"Select File",properties:["openFile"]});
      if (!r?.canceled && r?.filePaths?.[0]) document.getElementById("hc-path").value = r.filePaths[0];
    } catch{}
  }

  async function browseVerify() {
    try {
      const r = await window.dfir?.openDialog({title:"Select File to Verify",properties:["openFile"]});
      if (!r?.canceled && r?.filePaths?.[0]) document.getElementById("hc-verify-path").value = r.filePaths[0];
    } catch{}
  }

  async function computeHash() {
    const path   = document.getElementById("hc-path").value.trim();
    const caseId = document.getElementById("hc-case").value.trim() || null;
    if (!path) { alert("File path required."); return; }
    const resultEl = document.getElementById("hc-compute-result");
    resultEl.innerHTML = '<div class="loading-text">Computing…</div>';
    resultEl.classList.remove("hidden");
    try {
      const r = await fetch(`${BASE}/hash`, {
        method:"POST", headers:{"Content-Type":"application/json"},
        body: JSON.stringify({file_path:path, case_id:caseId, note:"manual_hash"})
      }).then(r=>r.json());
      if (r.sha256) {
        resultEl.innerHTML = `
          <div class="result-grid">
            <div class="result-row"><span class="result-label">SHA256</span><span class="result-value mono hash-value">${esc(r.sha256)}</span></div>
            <div class="result-row"><span class="result-label">MD5</span><span class="result-value mono hash-value">${esc(r.md5)}</span></div>
            <div class="result-row"><span class="result-label">Size</span><span class="result-value">${r.size_human||""}</span></div>
            <div class="result-row"><span class="result-label">File</span><span class="result-value mono">${esc(r.file_path)}</span></div>
          </div>
          <div class="alert alert-success mt-8">✅ Hash recorded in registry.</div>`;
        appLog(`Hash computed: ${path.split(/[/\\]/).pop()}`, "success");
        await loadRegistry();
      } else {
        resultEl.innerHTML = `<div class="alert alert-error">${esc(r.detail||"Hash failed")}</div>`;
      }
    } catch(e) { resultEl.innerHTML=`<div class="alert alert-error">Error: ${esc(e.message)}</div>`; }
  }

  async function verifyHash() {
    const path     = document.getElementById("hc-verify-path").value.trim();
    const expected = document.getElementById("hc-expected").value.trim();
    if (!path||!expected) { alert("File path and expected SHA256 required."); return; }
    const resultEl = document.getElementById("hc-verify-result");
    resultEl.innerHTML = '<div class="loading-text">Verifying…</div>';
    resultEl.classList.remove("hidden");
    try {
      const r = await fetch(`${BASE}/hash/verify`, {
        method:"POST", headers:{"Content-Type":"application/json"},
        body: JSON.stringify({file_path:path, expected_sha256:expected})
      }).then(r=>r.json());
      resultEl.innerHTML = r.verified
        ? `<div class="alert alert-success">✅ VERIFIED — Hashes match. File integrity confirmed.<br><span class="mono" style="font-size:11px">${esc(r.actual_sha256)}</span></div>`
        : `<div class="alert alert-error">❌ MISMATCH — File may be corrupted or modified!<br>Expected: <code>${esc(expected.slice(0,32))}…</code><br>Got: <code>${esc((r.actual_sha256||"").slice(0,32))}…</code></div>`;
      appLog(`Hash verify: ${r.verified?"PASS":"FAIL"}`, r.verified?"success":"error");
    } catch(e) { resultEl.innerHTML=`<div class="alert alert-error">${esc(e.message)}</div>`; }
  }

  async function loadRegistry() {
    // Load recent hashes from audit log
    try {
      const r = await fetch(`${BASE}/audit?limit=20`).then(r=>r.json());
      const tbody = document.getElementById("hc-registry-body");
      if (!tbody) return;
      const hashEntries = (r.entries||[]).filter(e=>e.action==="hash_file"||e.action==="manual_hash");
      if (!hashEntries.length) return;
      tbody.innerHTML = hashEntries.map(e => `<tr>
        <td class="mono" style="max-width:200px;overflow:hidden;text-overflow:ellipsis">${esc(e.input_path||"—")}</td>
        <td class="mono hash-value" style="font-size:10px">${esc((e.details||"").slice(0,32))}…</td>
        <td class="mono" style="font-size:10px;color:var(--text-dim)">—</td>
        <td>—</td>
        <td class="mono">${fmtDate(e.timestamp)}</td>
      </tr>`).join("");
    } catch{}
  }

  function esc(s){return String(s??"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");}
  function fmtDate(s){try{return new Date(s).toLocaleString();}catch{return s||"—";}}
  return {load, browse, browseVerify, computeHash, verifyHash};
})();


// ════════════════════════════════════════════════════════════════════
// IMPROVED SETTINGS PAGE
// ════════════════════════════════════════════════════════════════════
window.settingsPage = (() => {
  async function load() {
    const p = document.getElementById("page-settings");
    p.innerHTML = `
    <div class="page-header">
      <div><h1>⚙️ Settings</h1><p class="page-sub">Configure DFIR Toolkit — examiner defaults, AI mode, storage paths, and tool integrations.</p></div>
    </div>
    <div class="settings-grid">

      <!-- Examiner Defaults -->
      <div class="settings-section">
        <h3>🔬 Examiner Defaults</h3>
        <div class="form-group"><label>Default Examiner Name</label>
          <input type="text" id="set-examiner" placeholder="Your full name"/></div>
        <div class="form-group"><label>Organization / Lab</label>
          <input type="text" id="set-org" placeholder="e.g. Acme Corp IT Security"/></div>
      </div>

      <!-- AI Analysis -->
      <div class="settings-section">
        <h3>🤖 AI Analysis Mode</h3>
        <div class="form-group"><label>AI Backend</label>
          <select id="set-ai-mode" onchange="settingsPage.updateAiFields()">
            <option value="disabled">Disabled (offline only)</option>
            <option value="openai">OpenAI (GPT-4o)</option>
            <option value="anthropic">Anthropic (Claude)</option>
            <option value="local">Local (Ollama)</option>
          </select>
          <span class="hint">AI only summarizes parsed artifacts — it never invents evidence.</span></div>
        <div class="form-group" id="set-key-group">
          <label>API Key</label>
          <input type="password" id="set-ai-key" placeholder="sk-… or sk-ant-…"/></div>
        <div class="form-group" id="set-url-group">
          <label>Ollama URL</label>
          <input type="text" id="set-local-url" value="http://localhost:11434"/>
          <button class="btn btn-sm btn-ghost mt-8" onclick="settingsPage.testOllama()">Test Connection</button>
          <div id="set-ollama-result" class="hint mt-4"></div>
        </div>
      </div>

      <!-- Storage Paths -->
      <div class="settings-section">
        <h3>📂 Storage (Portable Mode)</h3>
        <div class="form-group"><label>Evidence Directory</label>
          <input type="text" id="set-ev-dir" value="./evidence/" readonly/>
          <span class="hint">All evidence stored next to the tool folder.</span></div>
        <div class="form-group"><label>Reports Directory</label>
          <input type="text" id="set-rp-dir" value="./reports/" readonly/></div>
        <div class="form-group"><label>Database</label>
          <input type="text" id="set-db" value="./dfir_toolkit.db" readonly/></div>
      </div>

      <!-- Tool Integrations -->
      <div class="settings-section">
        <h3>🔧 Tool Integrations</h3>
        <div id="set-tools-list" class="loading-text">Loading…</div>
      </div>

      <!-- About -->
      <div class="settings-section">
        <h3>ℹ️ About DFIR Toolkit</h3>
        <div id="set-about" class="loading-text">Loading…</div>
      </div>

      <!-- Save -->
      <div class="settings-section full-width">
        <button class="btn btn-primary" onclick="settingsPage.save()">💾 Save Settings</button>
        <div id="set-save-result" class="hidden mt-8"></div>
      </div>
    </div>`;

    await loadSettings();
    await loadToolStatus();
    await loadAbout();
  }

  async function loadSettings() {
    try {
      const s = await fetch(`${BASE}/settings`).then(r=>r.json());
      if (s.examiner) document.getElementById("set-examiner").value = s.examiner;
      if (s.org)      document.getElementById("set-org").value      = s.org;
      if (s.ai_mode)  document.getElementById("set-ai-mode").value  = s.ai_mode;
      if (s.ai_key)   document.getElementById("set-ai-key").value   = s.ai_key;
      if (s.local_ai_url) document.getElementById("set-local-url").value = s.local_ai_url;
      updateAiFields();
    } catch{}
  }

  function updateAiFields() {
    const mode = document.getElementById("set-ai-mode").value;
    const keyGroup = document.getElementById("set-key-group");
    const urlGroup = document.getElementById("set-url-group");
    if (keyGroup) keyGroup.style.display = (mode==="openai"||mode==="anthropic") ? "flex" : "none";
    if (urlGroup) urlGroup.style.display = mode==="local" ? "flex" : "none";
  }

  async function loadToolStatus() {
    try {
      const r = await fetch(`${BASE}/ram_capture/tools`).then(r=>r.json());
      const el = document.getElementById("set-tools-list");
      if (!el) return;
      const tools = r.tools || {};
      el.innerHTML = Object.entries(tools).map(([name, t]) => `
        <div style="display:flex;align-items:center;gap:10px;padding:8px 0;border-bottom:1px solid var(--border)">
          <span style="font-size:18px">${t.available?"✅":"⬜"}</span>
          <div><div style="font-size:12px;font-weight:600">${esc(name)}</div>
          <div style="font-size:11px;color:var(--text-dim)">${esc(t.description||"")}
          ${!t.available && t.url ? `<a href="${esc(t.url)}" style="color:var(--accent);margin-left:6px">Download ↗</a>` : ""}</div></div>
        </div>`).join("") + `<div class="hint mt-8">Place tools in: <code>backend/modules/ram_capture/tools/</code></div>`;
    } catch{}
  }

  async function loadAbout() {
    try {
      const r = await fetch(`${BASE}/health`).then(r=>r.json());
      const s = await fetch(`${BASE}/system`).then(r=>r.json());
      const el = document.getElementById("set-about");
      if (!el) return;
      el.innerHTML = `
        <div class="result-grid">
          <div class="result-row"><span class="result-label">Name</span><span class="result-value">${esc(r.name)}</span></div>
          <div class="result-row"><span class="result-label">Version</span><span class="result-value">${esc(r.version)}</span></div>
          <div class="result-row"><span class="result-label">Stage</span><span class="result-value">${esc(r.stage)}</span></div>
          <div class="result-row"><span class="result-label">Python</span><span class="result-value">${esc(s.python)}</span></div>
          <div class="result-row"><span class="result-label">OS</span><span class="result-value">${esc(s.os)}</span></div>
          <div class="result-row"><span class="result-label">API Routes</span><span class="result-value">57 endpoints</span></div>
          <div class="result-row"><span class="result-label">Tests</span><span class="result-value">70 passing</span></div>
        </div>`;
    } catch{}
  }

  async function testOllama() {
    const url = document.getElementById("set-local-url").value.trim();
    const el  = document.getElementById("set-ollama-result");
    if (!el) return;
    el.textContent = "Testing…";
    try {
      const r = await fetch(`${url}/api/tags`, {signal:AbortSignal.timeout(3000)}).then(r=>r.json());
      el.innerHTML = `<span style="color:var(--success)">✅ Connected. Models: ${(r.models||[]).map(m=>m.name).join(", ")||"none"}</span>`;
    } catch(e) {
      el.innerHTML = `<span style="color:var(--error)">❌ Not reachable. Start Ollama first.</span>`;
    }
  }

  async function save() {
    const settings = {
      examiner:     document.getElementById("set-examiner").value,
      org:          document.getElementById("set-org").value,
      ai_mode:      document.getElementById("set-ai-mode").value,
      ai_key:       document.getElementById("set-ai-key").value,
      local_ai_url: document.getElementById("set-local-url").value,
    };
    const resultEl = document.getElementById("set-save-result");
    try {
      await fetch(`${BASE}/settings`, {
        method:"POST", headers:{"Content-Type":"application/json"},
        body: JSON.stringify(settings)
      });
      resultEl.classList.remove("hidden");
      resultEl.innerHTML = '<div class="alert alert-success">✅ Settings saved.</div>';
      // Update in-memory settings so all pages get the new values immediately
      state.settings = settings;
      appLog("Settings saved.", "success");
      setTimeout(()=>resultEl.classList.add("hidden"), 3000);
    } catch(e) {
      resultEl.classList.remove("hidden");
      resultEl.innerHTML = `<div class="alert alert-error">Failed: ${esc(e.message)}</div>`;
    }
  }

  function esc(s){return String(s??"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");}
  return {load, save, updateAiFields, testOllama};
})();
