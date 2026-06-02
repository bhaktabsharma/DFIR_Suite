/**
 * DFIR Toolkit - All Remaining Module Pages
 * Disk Imaging, Disk Analysis, File System, Data Recovery, Data Carving, Reporting, AI Analysis
 */

const BASE = "http://127.0.0.1:7731/api";
const post = (ep, body) => fetch(BASE+ep,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)}).then(r=>r.json());
const get  = (ep) => fetch(BASE+ep).then(r=>r.json());


// ── Helper: prefill form fields from state ────────────────────────
function _prefill(caseFieldId, examinerFieldId) {
  const caseEl = document.getElementById(caseFieldId);
  const examEl = document.getElementById(examinerFieldId);
  if (caseEl && state?.activeCase)          caseEl.value = state.activeCase;
  if (examEl && state?.settings?.examiner)  examEl.value = state.settings.examiner;
}

// ════════════════════════════════════════════════════════════════════
// DISK IMAGING PAGE
// ════════════════════════════════════════════════════════════════════
window.diskImaging = (() => {
  let pollInterval = null;

  async function load() {
    const p = document.getElementById("page-disk_imaging");
    p.innerHTML = `
    <div class="page-header">
      <div><h1>💽 Disk Imaging</h1>
        <p class="page-sub">Create forensic disk images in RAW/DD format. All acquisitions are read-only.</p></div>
    </div>
    <div class="alert alert-warning">⚖️ <strong>Write-Blocker Reminder:</strong> Always attach a hardware or software write-blocker before connecting source media. Never image without write protection.</div>

    <div class="cards-row">
      <div class="card flex-1">
        <div class="card-title">💾 Available Disks & Partitions</div>
        <button class="btn btn-ghost btn-sm" onclick="diskImaging.refreshDisks()" style="margin-bottom:12px">↻ Refresh</button>
        <div id="di-disk-list" class="loading-text">Loading…</div>
      </div>
    </div>

    <div class="card mt-16">
      <div class="card-title">⚡ Create Forensic Image</div>
      <div class="form-grid">
        <div class="form-group"><label>Source Device <span class="required">*</span></label>
          <input type="text" id="di-source" placeholder="e.g. /dev/sdb or \\.\PhysicalDrive1"/></div>
        <div class="form-group"><label>Case ID <span class="required">*</span></label>
          <input type="text" id="di-case" placeholder="e.g. A1B2C3D4"/></div>
        <div class="form-group"><label>Examiner <span class="required">*</span></label>
          <input type="text" id="di-examiner" placeholder="Your name"/></div>
        <div class="form-group"><label>Image Format</label>
          <select id="di-format"><option value="raw">RAW/DD (recommended)</option><option value="e01">E01 (requires libewf)</option></select></div>
        <div class="form-group full-width"><label>Chain of Custody Notes</label>
          <input type="text" id="di-notes" placeholder="Write-blocker model, scene notes, warrant number…"/></div>
      </div>
      <div class="mt-16"><button class="btn btn-primary" id="di-start-btn" onclick="diskImaging.startImaging()">💽 Start Imaging</button></div>
    </div>

    <div class="card mt-16 hidden" id="di-progress-card">
      <div class="card-title">⏳ Imaging Progress</div>
      <div class="progress-status" id="di-status">Starting…</div>
      <div class="progress-bar-wrap mt-8"><div class="progress-bar-fill" id="di-bar" style="width:0%"></div></div>
      <div class="progress-stats-row mt-8">
        <span id="di-pct">0%</span><span id="di-speed">— MB/s</span>
        <span id="di-eta">ETA: —</span><span id="di-bad">Bad sectors: 0</span>
      </div>
    </div>

    <div class="card mt-16 hidden" id="di-result-card">
      <div class="card-title">✅ Imaging Complete</div>
      <div id="di-result-content"></div>
    </div>`;await refreshDisks();
  }

  async function refreshDisks() {
    try {
      const data = await get("/disk_imaging/disks");
      const el   = document.getElementById("di-disk-list");
      if (!el) return;
      if (!data.disks?.length) { el.textContent = "No disks found (may need admin privileges)."; return; }
      el.innerHTML = `<div class="table-wrap"><table class="data-table"><thead><tr><th>Device</th><th>Type</th><th>Size</th><th>FS</th><th>Model</th></tr></thead><tbody>
        ${data.disks.map(d => `<tr>
          <td class="mono" onclick="document.getElementById('di-source').value='${d.device}'" style="cursor:pointer;color:var(--accent)">${esc(d.device)}</td>
          <td>${esc(d.type||'')}</td>
          <td class="mono">${d.size_gb ? d.size_gb.toFixed(1)+' GB' : d.size_human||'—'}</td>
          <td class="mono">${esc(d.fstype||'')}</td>
          <td>${esc(d.model||'')}</td>
        </tr>`).join("")}
        </tbody></table></div>
        <p class="hint mt-8">💡 Click a device name to fill the source field.</p>`;
    } catch(e) { const el=document.getElementById("di-disk-list"); if(el) el.textContent="Failed: "+e.message; }
  }

  async function startImaging() {
    const source   = document.getElementById("di-source").value.trim();
    const caseId   = document.getElementById("di-case").value.trim();
    const examiner = document.getElementById("di-examiner").value.trim();
    const format   = document.getElementById("di-format").value;
    const notes    = document.getElementById("di-notes").value.trim();
    if (!source||!caseId||!examiner) { alert("Source device, Case ID, and Examiner are required."); return; }
    if (!confirm(`Start imaging ${source}?\n\nConfirm:\n• Write-blocker is attached\n• You have authorization\n• Sufficient disk space available`)) return;
    const btn = document.getElementById("di-start-btn");
    btn.disabled = true; btn.textContent = "⏳ Imaging…";
    document.getElementById("di-progress-card").classList.remove("hidden");
    try {
      
      const imgResp = await post("/disk_imaging/image", {source_device:source,case_id:caseId,examiner,image_format:format,notes});
      const jobId = imgResp.job_id;
      appLog(`Disk imaging started: ${source}`, "info");
      pollImaging(jobId);
    } catch(e) { btn.disabled=false; btn.textContent="💽 Start Imaging"; alert("Failed: "+e.message); }
  }

  function pollImaging(jobId) {
    if (pollInterval) clearInterval(pollInterval);
    pollInterval = setInterval(async () => {
      try {
        const d = await get(`/disk_imaging/progress/${encodeURIComponent(jobId)}`);
        const p = d.progress || {};
        const bar = document.getElementById("di-bar"); if(bar) bar.style.width = (p.percent||0)+"%";
        const st  = document.getElementById("di-status"); if(st) st.textContent = p.message||"Running…";
        document.getElementById("di-pct").textContent  = (p.percent||0)+"%";
        document.getElementById("di-speed").textContent= (p.speed_mbps||0)+" MB/s";
        document.getElementById("di-eta").textContent  = p.eta_seconds>0 ? "ETA: "+p.eta_seconds+"s" : "Finalizing…";
        document.getElementById("di-bad").textContent  = "Bad sectors: "+(p.bad_sectors||0);
        if (!d.running) {
          clearInterval(pollInterval);
          const btn=document.getElementById("di-start-btn"); if(btn){btn.disabled=false;btn.textContent="💽 Start Imaging";}
          showImagingResult(d.result);
        }
      } catch{}
    }, 1000);
  }

  function showImagingResult(r) {
    const card = document.getElementById("di-result-card"); if(!card) return;
    card.classList.remove("hidden");
    if (!r?.success) { document.getElementById("di-result-content").innerHTML=`<div class="alert alert-error">Failed: ${esc(r?.error||"Unknown")}</div>`; return; }
    appLog("Disk imaging complete: "+r.sha256?.slice(0,16)+"…", "success");
    document.getElementById("di-result-content").innerHTML = `
      <div class="result-grid">
        <div class="result-row"><span class="result-label">Image File</span><span class="result-value mono">${esc(r.image_path)}</span></div>
        <div class="result-row"><span class="result-label">Size</span><span class="result-value">${r.size_gb} GB</span></div>
        <div class="result-row"><span class="result-label">SHA256</span><span class="result-value mono hash-value">${esc(r.sha256)}</span></div>
        <div class="result-row"><span class="result-label">MD5</span><span class="result-value mono hash-value">${esc(r.md5)}</span></div>
        <div class="result-row"><span class="result-label">Bad Sectors</span><span class="result-value">${r.bad_sectors||0}</span></div>
        <div class="result-row"><span class="result-label">Evidence ID</span><span class="result-value mono">${esc(r.evidence_id||"—")}</span></div>
      </div>
      <div class="alert alert-success mt-16">✅ Image created and hashed. Use Disk Analysis to examine it.</div>`;
  }

  function esc(s){return String(s??"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");}
  return {load, refreshDisks, startImaging};
})();


// ════════════════════════════════════════════════════════════════════
// DISK ANALYSIS PAGE
// ════════════════════════════════════════════════════════════════════
window.diskAnalysis = (() => {
  let _result = null; let pollInterval = null;

  async function load() {
    const p = document.getElementById("page-disk_analysis");
    p.innerHTML = `
    <div class="page-header"><div><h1>🔍 Disk Analysis</h1><p class="page-sub">Analyze forensic disk images — partitions, artifacts, IOCs, timeline. Read-only mode.</p></div></div>
    <div class="card">
      <div class="card-title">📂 Load Disk Image</div>
      <div class="form-grid">
        <div class="form-group full-width"><label>Image Path <span class="required">*</span></label>
          <div class="path-input"><input type="text" id="da-path" placeholder="Path to .raw/.dd/.E01 disk image"/>
          <button class="btn btn-sm btn-ghost" onclick="diskAnalysis.browse()">Browse…</button></div></div>
        <div class="form-group"><label>Case ID</label><input type="text" id="da-case" placeholder="e.g. A1B2C3D4"/></div>
        <div class="form-group"><label>Examiner</label><input type="text" id="da-examiner" placeholder="Your name"/></div>
      </div>
      <div class="mt-16 flex gap-8">
        <button class="btn btn-ghost" onclick="diskAnalysis.detectOnly()">🔍 Detect Format & Partitions</button>
        <button class="btn btn-primary" id="da-start-btn" onclick="diskAnalysis.startAnalysis()">🔬 Full Analysis</button>
      </div>
    </div>

    <div class="card mt-16 hidden" id="da-detect-card"><div class="card-title">📀 Partition Table</div><div id="da-detect-content"></div></div>
    <div class="card mt-16 hidden" id="da-progress-card">
      <div class="card-title">⏳ Analysis Running</div>
      <div class="progress-bar-wrap"><div class="progress-bar-fill indeterminate"></div></div>
      <div class="progress-status" id="da-prog-msg">Analyzing…</div>
    </div>
    <div id="da-results" class="hidden">
      <div class="card mt-16" id="da-summary-card"><div class="card-title">📊 Analysis Summary</div><div id="da-summary-content"></div></div>
      <div class="card mt-16"><div class="card-title">🚨 Suspicious Findings</div>
        <div class="table-wrap"><table class="data-table"><thead><tr><th>Severity</th><th>Category</th><th>Artifact</th><th>What It Means</th><th>Impact</th></tr></thead>
        <tbody id="da-ioc-body"></tbody></table></div></div>
      <div class="card mt-16">
        <div class="tab-bar" id="da-tabs">
          <button class="tab active" data-tab="browser" onclick="diskAnalysis.switchTab('browser')">🌐 Browser</button>
          <button class="tab" data-tab="registry" onclick="diskAnalysis.switchTab('registry')">🗝️ Registry</button>
          <button class="tab" data-tab="prefetch" onclick="diskAnalysis.switchTab('prefetch')">⚡ Prefetch</button>
          <button class="tab" data-tab="usb" onclick="diskAnalysis.switchTab('usb')">🔌 USB</button>
          <button class="tab" data-tab="lolbas" onclick="diskAnalysis.switchTab('lolbas')">💀 LOLBaS</button>
          <button class="tab" data-tab="urls" onclick="diskAnalysis.switchTab('urls')">🌍 URLs</button>
          <button class="tab" data-tab="creds" onclick="diskAnalysis.switchTab('creds')">🔑 Credentials</button>
        </div>
        <div id="da-tab-content" class="tab-content"></div>
      </div>
    </div>`;}

  async function browse() {
    try {
      const r = await window.dfir?.openDialog({title:"Select Disk Image",properties:["openFile"],filters:[{name:"Disk Images",extensions:["raw","dd","img","E01","e01","bin"]}]});
      if (!r?.canceled && r?.filePaths?.length) document.getElementById("da-path").value = r.filePaths[0];
    } catch{}
  }

  async function detectOnly() {
    const path = document.getElementById("da-path").value.trim();
    if (!path) { alert("Enter image path first."); return; }
    try {
      const [fmt, parts] = await Promise.all([
        post("/disk_analysis/detect", {image_path:path,case_id:"",examiner:""}),
        post("/disk_analysis/partitions", {image_path:path,case_id:"",examiner:""}),
      ]);
      const card = document.getElementById("da-detect-card"); card.classList.remove("hidden");
      document.getElementById("da-detect-content").innerHTML = `
        <div class="info-text"><strong>Format:</strong> ${esc(fmt.format||"unknown")} &mdash; <strong>Size:</strong> ${fmt.size_gb||0} GB &mdash; <strong>Partition Table:</strong> ${esc(parts.type||"unknown")}</div>
        <div class="table-wrap mt-16"><table class="data-table"><thead><tr><th>#</th><th>Type</th><th>Name</th><th>Offset</th><th>Size</th><th>Forensic Note</th></tr></thead>
        <tbody>${(parts.partitions||[]).map(p=>`<tr>
          <td>${p.number}</td><td class="mono">${esc(p.type_name||p.type_code)}</td><td>${esc(p.name||"—")}</td>
          <td class="mono">0x${(p.offset_bytes||0).toString(16)}</td><td>${p.size_gb||0} GB</td>
          <td style="font-size:11px;color:var(--sub)">${esc(p.forensic_note||"")}</td>
        </tr>`).join("")||'<tr><td colspan="6" class="empty-row">No partitions found.</td></tr>'}
        </tbody></table></div>`;
    } catch(e) { alert("Failed: "+e.message); }
  }

  async function startAnalysis() {
    const path=document.getElementById("da-path").value.trim(),caseId=document.getElementById("da-case").value.trim(),examiner=document.getElementById("da-examiner").value.trim();
    if (!path) { alert("Image path required."); return; }
    const btn=document.getElementById("da-start-btn"); btn.disabled=true; btn.textContent="⏳ Analyzing…";
    document.getElementById("da-progress-card").classList.remove("hidden");
    document.getElementById("da-results").classList.add("hidden");
    try {
      const d = await post("/disk_analysis/analyze",{image_path:path,case_id:caseId,examiner});
      const jobId = d.job_id;
      appLog("Disk analysis started: "+jobId,"info");
      pollInterval = setInterval(async()=>{
        try {
          const r = await get(`/disk_analysis/result/${encodeURIComponent(jobId)}`);
          if (!r.running) {
            clearInterval(pollInterval);
            document.getElementById("da-progress-card").classList.add("hidden");
            btn.disabled=false; btn.textContent="🔬 Full Analysis";
            if (r.result) { _result=r.result; renderResults(r.result); appLog("Disk analysis complete.","success"); }
          }
        } catch{}
      },1200);
    } catch(e){btn.disabled=false;btn.textContent="🔬 Full Analysis";alert("Failed: "+e.message);}
  }

  function renderResults(r) {
    document.getElementById("da-results").classList.remove("hidden");
    const s = r.summary||{};
    document.getElementById("da-summary-content").innerHTML = `
      <div class="stats-row" style="grid-template-columns:repeat(5,1fr)">
        ${[["📦 Partitions",s.partition_count||0],["🚨 Suspicious",s.total_suspicious||0],["🌐 Browser",s.browser_artifacts||0],
           ["🌍 URLs",s.urls_found||0],["🔑 Creds",s.credential_hints||0]].map(([l,v])=>`
          <div class="stat-card"><div class="stat-info"><div class="stat-value">${v}</div><div class="stat-label">${l}</div></div></div>`).join("")}
      </div>`;
    const tbody = document.getElementById("da-ioc-body");
    const iocs  = r.artifacts?.suspicious||[];
    const sc = {critical:"badge-critical",high:"badge-error",medium:"badge-warning",low:"badge-info"};
    tbody.innerHTML = iocs.length
      ? iocs.map(i=>`<tr><td><span class="badge ${sc[i.severity]||'badge-info'}">${i.severity}</span></td>
          <td class="mono">${esc(i.category||"")}</td><td class="mono">${esc(String(i.artifact||"").slice(0,50))}</td>
          <td style="font-size:11px">${esc(i.what||"")}</td><td style="font-size:11px;color:var(--warning)">${esc(i.impact||"")}</td></tr>`).join("")
      : '<tr><td colspan="5" class="empty-row">No suspicious indicators found.</td></tr>';
    switchTab("browser");
  }

  function switchTab(tab) {
    document.querySelectorAll("#da-tabs .tab").forEach(t=>t.classList.toggle("active",t.dataset.tab===tab));
    const c=document.getElementById("da-tab-content"); if(!c||!_result) return;
    const a=_result.artifacts||{};
    const tables = {
      browser:  { title:"Browser Artifacts", data: a.browser_hints?.artifacts||[], cols:["artifact","description","found_at_mb","severity"] },
      registry: { title:"Registry Keys of Interest", data: a.registry_hints?.keys_of_interest||[], cols:["key","note","severity"] },
      prefetch: { title:"Prefetch Entries", data: a.prefetch_hints?.entries||[], cols:["header","offset"] },
      usb:      { title:"USB History Indicators", data: a.usb_history?.indicators?.map(i=>({indicator:i}))||[], cols:["indicator"] },
      lolbas:   { title:"LOLBaS Commands Found", data: a.executables?.suspicious_cmds||[], cols:["pattern","severity","note"] },
      urls:     { title:"URLs Found on Disk", data: (a.urls?.urls||[]).slice(0,100).map(u=>({url:u})), cols:["url"] },
      creds:    { title:"Credential Hints", data: a.credentials?.items||[], cols:["type","severity","note"] },
    };
    const t = tables[tab]; if (!t) return;
    if (!t.data.length) { c.innerHTML=`<p class="info-text">No ${t.title.toLowerCase()} found.</p>`; return; }
    c.innerHTML=`<div class="table-wrap"><table class="data-table"><thead><tr>${t.cols.map(col=>`<th>${col}</th>`).join("")}</tr></thead>
      <tbody>${t.data.slice(0,200).map(row=>`<tr>${t.cols.map(col=>`<td class="mono" style="font-size:11px">${esc(String(row[col]||"—").slice(0,120))}</td>`).join("")}</tr>`).join("")}
      </tbody></table></div>`;
  }

  function esc(s){return String(s??"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");}
  return {load,browse,detectOnly,startAnalysis,switchTab};
})();


// ════════════════════════════════════════════════════════════════════
// FILE SYSTEM ANALYSIS PAGE
// ════════════════════════════════════════════════════════════════════
window.filesystems = (() => {
  async function load() {
    const p = document.getElementById("page-filesystems");
    p.innerHTML = `
    <div class="page-header"><div><h1>🗄️ File System Analysis</h1><p class="page-sub">Deep NTFS / EXT4 / FAT32 parsing — MFT, USN Journal, inodes, ADS, timestamps, anomalies.</p></div></div>
    <div class="card">
      <div class="card-title">📂 Select Image & Partition</div>
      <div class="form-grid">
        <div class="form-group full-width"><label>Image Path <span class="required">*</span></label>
          <input type="text" id="fs-path" placeholder="Path to disk image"/></div>
        <div class="form-group"><label>Partition Offset (bytes)</label>
          <input type="number" id="fs-offset" value="0" min="0"/><span class="hint">Use 0 for whole-disk images or enter partition byte offset from Disk Analysis.</span></div>
        <div class="form-group"><label>Case ID</label><input type="text" id="fs-case"/></div>
      </div>
      <div class="mt-16"><button class="btn btn-primary" id="fs-btn" onclick="filesystems.startAnalysis()">🗄️ Analyze File System</button></div>
    </div>
    <div class="card mt-16 hidden" id="fs-result-card"><div class="card-title">📋 File System Details</div><div id="fs-result-content"></div></div>`;}

  async function startAnalysis() {
    const path=document.getElementById("fs-path").value.trim();
    const offset=parseInt(document.getElementById("fs-offset").value)||0;
    const caseId=document.getElementById("fs-case").value.trim();
    if (!path){alert("Image path required.");return;}
    const btn=document.getElementById("fs-btn"); btn.disabled=true; btn.textContent="⏳ Analyzing…";
    try {
      const d = await post("/filesystems/analyze",{image_path:path,offset,case_id:caseId,examiner:""});
      const jobId=d.job_id;
      const poll=setInterval(async()=>{
        const r=await get(`/filesystems/result/${encodeURIComponent(jobId)}`);
        if(!r.running){
          clearInterval(poll); btn.disabled=false; btn.textContent="🗄️ Analyze File System";
          if(r.result) renderFs(r.result);
        }
      },1000);
    } catch(e){btn.disabled=false;btn.textContent="🗄️ Analyze File System";alert("Failed: "+e.message);}
  }

  function renderFs(r) {
    const card=document.getElementById("fs-result-card"); card.classList.remove("hidden");
    const sb=r.superblock||r.boot_sector||{};
    const rows=Object.entries(sb).map(([k,v])=>`<div class="result-row"><span class="result-label">${k}</span><span class="result-value mono">${esc(String(v))}</span></div>`).join("");
    const anomalies=(r.anomalies||[]).map(a=>`<div class="alert alert-warning">⚠️ <strong>${esc(a.type)}</strong>: ${esc(a.note)}</div>`).join("");
    const ads=(r.ads_hints||[]).map(a=>`<div class="alert alert-warning">🔍 ADS: <code>${esc(a.value)}</code> — ${esc(a.note)}</div>`).join("");
    document.getElementById("fs-result-content").innerHTML = `
      <div class="info-text"><strong>File System:</strong> ${esc(r.fs_type||r.fs_name||"unknown")}</div>
      ${r.forensic_note?`<div class="alert alert-info mt-8">ℹ️ ${esc(r.forensic_note)}</div>`:""}
      <div class="sub-title mt-16">Boot Sector / Superblock</div>
      <div class="result-grid">${rows||'<p class="info-text">No boot sector data parsed.</p>'}</div>
      ${anomalies ? `<div class="sub-title mt-16">⚠️ Anomalies</div>${anomalies}` : ""}
      ${ads ? `<div class="sub-title mt-16">🔍 Alternate Data Streams</div>${ads}` : ""}
      ${r.mft_info ? `<div class="sub-title mt-16">MFT Info</div><div class="alert alert-info">${esc(JSON.stringify(r.mft_info))}</div>` : ""}
      ${r.note ? `<div class="alert alert-info mt-8">${esc(r.note)}</div>` : ""}`;
  }
  function esc(s){return String(s??"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");}
  return {load,startAnalysis};
})();


// ════════════════════════════════════════════════════════════════════
// DATA RECOVERY PAGE
// ════════════════════════════════════════════════════════════════════
window.dataRecovery = (() => {
  async function load() {
    const p = document.getElementById("page-data_recovery");
    p.innerHTML = `
    <div class="page-header"><div><h1>♻️ Data Recovery</h1><p class="page-sub">Recover deleted files from NTFS/FAT32/EXT4 disk images. All output goes to a separate folder — source is never modified.</p></div></div>
    <div class="card">
      <div class="card-title">🔧 Recovery Settings</div>
      <div class="form-grid">
        <div class="form-group full-width"><label>Image Path <span class="required">*</span></label>
          <input type="text" id="dr-path" placeholder="Path to disk image"/></div>
        <div class="form-group"><label>Case ID <span class="required">*</span></label><input type="text" id="dr-case"/></div>
        <div class="form-group"><label>Examiner</label><input type="text" id="dr-examiner"/></div>
        <div class="form-group"><label>Partition Offset (bytes)</label><input type="number" id="dr-offset" value="0"/></div>
      </div>
      <div class="mt-16 flex gap-8">
        <button class="btn btn-ghost" onclick="dataRecovery.detectFs()">🔍 Detect File System</button>
        <button class="btn btn-primary" id="dr-btn" onclick="dataRecovery.startRecovery()">♻️ Start Recovery</button>
      </div>
    </div>
    <div id="dr-fs-info" class="hidden card mt-16"><div class="card-title">📀 Detected File System</div><div id="dr-fs-content"></div></div>
    <div class="card mt-16 hidden" id="dr-progress-card">
      <div class="card-title">⏳ Recovery Progress</div>
      <div class="progress-bar-wrap"><div class="progress-bar-fill" id="dr-bar" style="width:0%"></div></div>
      <div class="progress-stats-row mt-8"><span id="dr-pct">0%</span><span id="dr-found">0 files found</span><span id="dr-msg">Starting…</span></div>
    </div>
    <div class="card mt-16 hidden" id="dr-result-card">
      <div class="card-title">✅ Recovery Complete</div><div id="dr-result-content"></div>
    </div>`;}

  async function detectFs() {
    const path=document.getElementById("dr-path").value.trim();
    const offset=parseInt(document.getElementById("dr-offset").value)||0;
    if (!path){alert("Image path required.");return;}
    try {
      const r = await post("/data_recovery/detect-fs",{image_path:path,case_id:"",examiner:"",offset});
      const card=document.getElementById("dr-fs-info"); card.classList.remove("hidden");
      document.getElementById("dr-fs-content").innerHTML=`<div class="info-text">Detected: <strong>${esc(r.fs_type||"unknown")}</strong></div>
        ${r.fs_type==="unknown"?`<div class="alert alert-warning mt-8">File system not recognized. Try Data Carving instead.</div>`:""}`;
    } catch(e){alert("Failed: "+e.message);}
  }

  async function startRecovery() {
    const path=document.getElementById("dr-path").value.trim();
    const caseId=document.getElementById("dr-case").value.trim();
    const examiner=document.getElementById("dr-examiner").value.trim();
    const offset=parseInt(document.getElementById("dr-offset").value)||0;
    if (!path||!caseId){alert("Image path and Case ID required.");return;}
    const btn=document.getElementById("dr-btn"); btn.disabled=true; btn.textContent="⏳ Recovering…";
    document.getElementById("dr-progress-card").classList.remove("hidden");
    try {
      const d = await post("/data_recovery/recover",{image_path:path,case_id:caseId,examiner,offset});
      const jobId=d.job_id;
      appLog("Data recovery started: "+jobId,"info");
      const poll=setInterval(async()=>{
        const r=await get(`/data_recovery/progress/${encodeURIComponent(jobId)}`);
        const prog=r.progress||{};
        document.getElementById("dr-bar").style.width=(prog.percent||0)+"%";
        document.getElementById("dr-pct").textContent=(prog.percent||0)+"%";
        document.getElementById("dr-found").textContent=(prog.found||0)+" files found";
        document.getElementById("dr-msg").textContent=prog.message||"Running…";
        if (!r.running) {
          clearInterval(poll); btn.disabled=false; btn.textContent="♻️ Start Recovery";
          if (r.result) showRecoveryResult(r.result);
        }
      },1000);
    } catch(e){btn.disabled=false;btn.textContent="♻️ Start Recovery";alert("Failed: "+e.message);}
  }

  function showRecoveryResult(r) {
    const card=document.getElementById("dr-result-card"); card.classList.remove("hidden");
    if (!r.success){document.getElementById("dr-result-content").innerHTML=`<div class="alert alert-error">${esc(r.error||"Unknown error")}${r.suggestion?`<br><br>💡 ${esc(r.suggestion)}`:""}</div>`;return;}
    appLog(`Recovery complete: ${r.recovered_count} files`, "success");
    const files=r.files||[];
    document.getElementById("dr-result-content").innerHTML = `
      <div class="info-text"><strong>${r.recovered_count}</strong> deleted files found using method: <code>${esc(r.method)}</code></div>
      <div class="alert alert-info mt-8">${esc(r.forensic_note||"")}</div>
      <div class="table-wrap mt-16"><table class="data-table">
        <thead><tr><th>Name</th><th>Size</th><th>Status</th><th>Recoverability</th><th>SHA256</th></tr></thead>
        <tbody>${files.slice(0,200).map(f=>`<tr>
          <td class="mono">${esc(f.name||"(unknown)")}</td>
          <td class="mono">${(f.size||0).toLocaleString()} B</td>
          <td><span class="badge badge-warning">${esc(f.status)}</span></td>
          <td><span class="badge badge-${f.recoverability==='good'?'low':f.recoverability==='partial'?'warning':'info'}">${esc(f.recoverability||"—")}</span></td>
          <td class="mono" style="font-size:10px">${esc((f.sha256||"—").slice(0,16))}…</td>
        </tr>`).join("")||'<tr><td colspan="5" class="empty-row">No files recovered.</td></tr>'}
        </tbody></table></div>
      <div class="hint mt-8">Output directory: <code>${esc(r.output_dir||"")}</code></div>`;
  }
  function esc(s){return String(s??"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");}
  return {load,detectFs,startRecovery};
})();


// ════════════════════════════════════════════════════════════════════
// DATA CARVING PAGE
// ════════════════════════════════════════════════════════════════════
window.dataCarving = (() => {
  async function load() {
    const p = document.getElementById("page-data_carving");
    p.innerHTML = `
    <div class="page-header"><div><h1>🪄 Data Carving</h1><p class="page-sub">Signature-based file carving. Recovers files from raw images even without file system metadata.</p></div></div>
    <div class="cards-row">
      <div class="card flex-2">
        <div class="card-title">🔧 Carving Settings</div>
        <div class="form-grid">
          <div class="form-group full-width"><label>Image Path <span class="required">*</span></label>
            <input type="text" id="dc-path" placeholder="Path to disk image or partition image"/></div>
          <div class="form-group"><label>Case ID <span class="required">*</span></label><input type="text" id="dc-case"/></div>
          <div class="form-group"><label>Examiner</label><input type="text" id="dc-examiner"/></div>
          <div class="form-group"><label>Max Files to Carve</label><input type="number" id="dc-maxfiles" value="10000" min="1"/></div>
          <div class="form-group full-width"><label>File Types to Carve</label>
            <div id="dc-type-grid" class="type-select-grid"></div>
            <span class="hint">Leave all unchecked to carve ALL supported types.</span>
          </div>
        </div>
        <div class="mt-16"><button class="btn btn-primary" id="dc-btn" onclick="dataCarving.startCarving()">🪄 Start Carving</button></div>
      </div>
      <div class="card flex-1">
        <div class="card-title">📋 Supported Signatures</div>
        <div id="dc-sigs" class="loading-text">Loading…</div>
      </div>
    </div>

    <div class="card mt-16 hidden" id="dc-progress-card">
      <div class="card-title">⏳ Carving Progress</div>
      <div class="progress-bar-wrap"><div class="progress-bar-fill" id="dc-bar" style="width:0%"></div></div>
      <div class="progress-stats-row mt-8"><span id="dc-pct">0%</span><span id="dc-found">0 files</span><span id="dc-scanned">0 MB scanned</span><span id="dc-msg">Starting…</span></div>
    </div>

    <div class="card mt-16 hidden" id="dc-result-card">
      <div class="card-title">✅ Carving Complete</div><div id="dc-result-content"></div>
    </div>`;await loadSignatures();
  }

  async function loadSignatures() {
    try {
      const d   = await get("/data_carving/signatures");
      const sigs = d.signatures||{};
      const el   = document.getElementById("dc-sigs");
      el.innerHTML = Object.entries(sigs).map(([k,s])=>`
        <div style="display:flex;justify-content:space-between;padding:4px 0;border-bottom:1px solid var(--border);font-size:11px">
          <span class="mono">${esc(k)}</span>
          <span style="color:var(--sub)">${esc(s.desc)}</span>
          <span style="color:var(--text-dim)">${s.max_size_mb}MB</span>
        </div>`).join("");

      const grid = document.getElementById("dc-type-grid");
      const cats = {};
      Object.entries(sigs).forEach(([k,s])=>{ cats[s.category]=(cats[s.category]||[]).concat(k); });
      grid.innerHTML = Object.entries(cats).map(([cat,types])=>`
        <div class="type-cat"><strong style="font-size:10px;color:var(--sub);text-transform:uppercase">${cat}</strong>
          ${types.map(t=>`<label class="type-check"><input type="checkbox" value="${t}" id="dc-type-${t}"/> ${t}</label>`).join("")}
        </div>`).join("");
    } catch(e) { const el=document.getElementById("dc-sigs"); if(el) el.textContent="Failed to load: "+e.message; }
  }

  async function startCarving() {
    const path=document.getElementById("dc-path").value.trim();
    const caseId=document.getElementById("dc-case").value.trim();
    const examiner=document.getElementById("dc-examiner").value.trim();
    const maxFiles=parseInt(document.getElementById("dc-maxfiles").value)||10000;
    if (!path||!caseId){alert("Image path and Case ID required.");return;}
    const checked=[...document.querySelectorAll("#dc-type-grid input:checked")].map(i=>i.value);
    const fileTypes=checked.length?checked:null;
    const btn=document.getElementById("dc-btn"); btn.disabled=true; btn.textContent="⏳ Carving…";
    document.getElementById("dc-progress-card").classList.remove("hidden");
    try {
      const d=await post("/data_carving/carve",{image_path:path,case_id:caseId,examiner,file_types:fileTypes,max_files:maxFiles});
      appLog("Data carving started: "+d.job_id,"info");
      const poll=setInterval(async()=>{
        const r=await get(`/data_carving/progress/${encodeURIComponent(d.job_id)}`);
        const prog=r.progress||{};
        document.getElementById("dc-bar").style.width=(prog.percent||0)+"%";
        document.getElementById("dc-pct").textContent=(prog.percent||0)+"%";
        document.getElementById("dc-found").textContent=(prog.found||0)+" files";
        document.getElementById("dc-scanned").textContent=(prog.scanned_mb||0)+" MB scanned";
        document.getElementById("dc-msg").textContent=prog.message||"Carving…";
        if (!r.running) {
          clearInterval(poll); btn.disabled=false; btn.textContent="🪄 Start Carving";
          if (r.result) showCarvingResult(r.result);
        }
      },1000);
    } catch(e){btn.disabled=false;btn.textContent="🪄 Start Carving";alert("Failed: "+e.message);}
  }

  function showCarvingResult(r) {
    const card=document.getElementById("dc-result-card"); card.classList.remove("hidden");
    if (!r.success){document.getElementById("dc-result-content").innerHTML=`<div class="alert alert-error">${esc(r.error||"Unknown")}</div>`;return;}
    appLog(`Carving complete: ${r.carved_count} files recovered`,"success");
    const byCat=r.by_category||{};
    document.getElementById("dc-result-content").innerHTML=`
      <div class="info-text"><strong>${r.carved_count}</strong> files carved</div>
      <div class="alert alert-info mt-8">${esc(r.forensic_note||"")}</div>
      <div class="stats-row mt-16" style="grid-template-columns:repeat(auto-fill,minmax(120px,1fr))">
        ${Object.entries(byCat).map(([cat,cnt])=>`<div class="stat-card"><div class="stat-info"><div class="stat-value">${cnt}</div><div class="stat-label">${cat}</div></div></div>`).join("")}
      </div>
      <div class="table-wrap mt-16"><table class="data-table">
        <thead><tr><th>#</th><th>Type</th><th>Category</th><th>Offset</th><th>Size</th><th>Confidence</th><th>SHA256</th><th>Suspicious</th></tr></thead>
        <tbody>${(r.files||[]).slice(0,300).map(f=>`<tr>
          <td class="mono">${f.file_num}</td><td class="mono">${esc(f.sig_type)}</td><td>${esc(f.category)}</td>
          <td class="mono">${esc(f.offset)}</td><td class="mono">${(f.size_bytes||0).toLocaleString()}</td>
          <td><span class="badge badge-${f.confidence==='high'?'low':f.confidence==='medium'?'warning':'info'}">${f.confidence}</span></td>
          <td class="mono" style="font-size:10px">${esc((f.sha256||"").slice(0,16))}…</td>
          <td>${f.suspicious?.flagged?'<span class="badge badge-error">⚠️ Flagged</span>':'—'}</td>
        </tr>`).join("")||'<tr><td colspan="8" class="empty-row">No files carved.</td></tr>'}
        </tbody></table></div>
      <div class="hint mt-8">Output: <code>${esc(r.output_dir||"")}</code></div>`;
  }
  function esc(s){return String(s??"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");}
  return {load,startCarving};
})();


// ════════════════════════════════════════════════════════════════════
// REPORTING PAGE
// ════════════════════════════════════════════════════════════════════
window.reporting = (() => {
  async function load() {
    const p = document.getElementById("page-reporting");
    p.innerHTML = `
    <div class="page-header"><div><h1>📊 Reports</h1><p class="page-sub">Generate professional forensic reports (HTML + PDF) with evidence inventory, IOCs, timeline, and chain of custody.</p></div></div>
    <div class="card">
      <div class="card-title">📝 Generate Report</div>
      <div class="form-grid">
        <div class="form-group"><label>Case ID <span class="required">*</span></label><input type="text" id="rp-case" placeholder="e.g. A1B2C3D4"/></div>
        <div class="form-group"><label>Examiner <span class="required">*</span></label><input type="text" id="rp-examiner" placeholder="Your name"/></div>
        <div class="form-group full-width"><label>Output Formats</label>
          <div class="flex gap-16" style="margin-top:6px">
            <label style="display:flex;align-items:center;gap:8px;cursor:pointer"><input type="checkbox" id="rp-html" checked/> HTML (recommended)</label>
            <label style="display:flex;align-items:center;gap:8px;cursor:pointer"><input type="checkbox" id="rp-pdf"/> PDF (requires weasyprint or reportlab)</label>
          </div>
        </div>
      </div>
      <div class="mt-16"><button class="btn btn-primary" id="rp-btn" onclick="reporting.generate()">📊 Generate Report</button></div>
    </div>
    <div class="card mt-16 hidden" id="rp-result-card"><div class="card-title">✅ Report Ready</div><div id="rp-result-content"></div></div>
    <div class="card mt-16">
      <div class="card-title">📁 Previous Reports</div>
      <div id="rp-prev-list"><p class="info-text">Reports appear here after generation.</p></div>
    </div>`;}

  async function generate() {
    const caseId=document.getElementById("rp-case").value.trim();
    const examiner=document.getElementById("rp-examiner").value.trim();
    if (!caseId||!examiner){alert("Case ID and Examiner required.");return;}
    const formats=[];
    if (document.getElementById("rp-html").checked) formats.push("html");
    if (document.getElementById("rp-pdf").checked)  formats.push("pdf");
    if (!formats.length){alert("Select at least one format.");return;}
    const btn=document.getElementById("rp-btn"); btn.disabled=true; btn.textContent="⏳ Generating…";
    try {
      const r=await post("/reporting/generate",{case_id:caseId,examiner,formats});
      btn.disabled=false; btn.textContent="📊 Generate Report";
      if (!r.success){document.getElementById("rp-result-card").classList.remove("hidden");
        document.getElementById("rp-result-content").innerHTML=`<div class="alert alert-error">${esc(r.error||"Failed")}</div>`;return;}
      appLog("Report generated for case "+caseId,"success");
      document.getElementById("rp-result-card").classList.remove("hidden");
      const outputs=r.outputs||{};
      document.getElementById("rp-result-content").innerHTML=`
        <div class="info-text">Report generated at: ${esc(r.generated_at)}</div>
        <div class="stats-row mt-16" style="grid-template-columns:repeat(3,1fr)">
          <div class="stat-card"><div class="stat-info"><div class="stat-value">${r.evidence_count||0}</div><div class="stat-label">Evidence Items</div></div></div>
          <div class="stat-card"><div class="stat-info"><div class="stat-value">${r.ioc_count||0}</div><div class="stat-label">IOCs</div></div></div>
          <div class="stat-card"><div class="stat-info"><div class="stat-value">${r.audit_entries||0}</div><div class="stat-label">Audit Entries</div></div></div>
        </div>
        <div class="result-grid mt-16">
          ${outputs.html?`<div class="result-row"><span class="result-label">HTML Report</span>
            <span class="result-value"><code>${esc(outputs.html.path)}</code>
            <button class="btn btn-sm btn-ghost" onclick="window.dfir?.openFolder('${esc(outputs.html.path.replace(/['"]/g,""))}')">Open Folder</button></span></div>`:""}
          ${outputs.pdf?`<div class="result-row"><span class="result-label">PDF Report</span>
            <span class="result-value"><code>${esc(outputs.pdf.path)}</code></span></div>`:""}
          ${outputs.pdf_error?`<div class="result-row"><span class="result-label">PDF Error</span><span class="result-value" style="color:var(--warning)">${esc(outputs.pdf_error)}</span></div>`:""}
        </div>
        <div class="alert alert-success mt-16">✅ Report saved to reports/${esc(caseId)}/ folder.</div>`;
    } catch(e){btn.disabled=false;btn.textContent="📊 Generate Report";alert("Failed: "+e.message);}
  }
  function esc(s){return String(s??"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");}
  return {load,generate};
})();


// ════════════════════════════════════════════════════════════════════
// AI ANALYSIS PAGE
// ════════════════════════════════════════════════════════════════════
window.aiAnalysis = (() => {
  async function load() {
    const p = document.getElementById("page-ai_analysis");
    p.innerHTML = `
    <div class="page-header"><div><h1>🤖 AI Analysis</h1><p class="page-sub">AI-assisted forensic artifact analysis. Summarizes findings, highlights suspicious activity, and generates investigation questions.</p></div></div>
    <div class="alert alert-info">🤖 AI summarizes ONLY the artifacts provided. It never invents evidence. All AI conclusions are clearly labeled and must be independently verified by the examiner.</div>

    <div id="ai-status-card" class="card"><div class="card-title">⚙️ AI Engine Status</div><div id="ai-status-content" class="loading-text">Loading…</div></div>

    <div class="card mt-16">
      <div class="card-title">💬 Custom Forensic Query</div>
      <div class="form-group">
        <label>Forensic Question / Artifact Data</label>
        <textarea id="ai-prompt" rows="5" placeholder="Paste forensic artifacts or ask a specific forensic question…&#10;&#10;Example: 'Analyze these suspicious indicators: [paste findings here]'"></textarea>
      </div>
      <div class="form-grid mt-16">
        <div class="form-group"><label>Case ID</label><input type="text" id="ai-case"/></div>
        <div class="form-group"><label>Examiner</label><input type="text" id="ai-examiner"/></div>
        <div class="form-group"><label>AI Mode Override</label>
          <select id="ai-mode-override">
            <option value="">Use configured mode</option>
            <option value="openai">OpenAI (GPT-4o)</option>
            <option value="anthropic">Anthropic (Claude)</option>
            <option value="local">Local (Ollama)</option>
          </select>
        </div>
        <div class="form-group"><label>API Key (optional override)</label><input type="password" id="ai-key-override" placeholder="Leave blank to use saved key"/></div>
      </div>
      <div class="mt-16"><button class="btn btn-primary" id="ai-query-btn" onclick="aiAnalysis.runQuery()">🤖 Run AI Analysis</button></div>
    </div>

    <div class="card mt-16 hidden" id="ai-result-card">
      <div class="card-title">🤖 AI Analysis Result <span style="font-size:10px;color:var(--text-dim);font-weight:400">— AI-generated, must be independently verified</span></div>
      <div id="ai-result-content"></div>
    </div>`;await loadAiStatus();
  }

  async function loadAiStatus() {
    try {
      const d=await get("/ai_analysis/ai-status");
      const el=document.getElementById("ai-status-content");
      const modeColors={disabled:"var(--text-dim)",openai:"var(--success)",anthropic:"var(--accent)",local:"var(--warning)"};
      el.innerHTML=`
        <div class="info-text">Active Mode: <strong style="color:${modeColors[d.mode]||'var(--text)'}">${d.mode.toUpperCase()}</strong></div>
        <div class="stats-row mt-16" style="grid-template-columns:repeat(3,1fr)">
          ${[["OpenAI",d.backends.openai.available],["Anthropic (Claude)",d.backends.anthropic.available],["Local (Ollama)",d.mode==="local"]].map(([name,avail])=>`
          <div class="stat-card"><div class="stat-icon">${avail?"✅":"⬜"}</div><div class="stat-info"><div class="stat-label">${name}</div></div></div>`).join("")}
        </div>
        ${d.mode==="disabled"?`<div class="alert alert-warning mt-8">AI is disabled. Go to <strong>Settings</strong> to configure an AI backend.</div>`:""}
        <div class="hint mt-8">${esc(d.disclaimer)}</div>`;
    } catch{}
  }

  async function runQuery() {
    const prompt=document.getElementById("ai-prompt").value.trim();
    const caseId=document.getElementById("ai-case").value.trim();
    const examiner=document.getElementById("ai-examiner").value.trim();
    const mode=document.getElementById("ai-mode-override").value||undefined;
    const apiKey=document.getElementById("ai-key-override").value.trim()||undefined;
    if (!prompt){alert("Enter a forensic question or paste artifact data.");return;}
    const btn=document.getElementById("ai-query-btn"); btn.disabled=true; btn.textContent="⏳ Analyzing…";
    document.getElementById("ai-result-card").classList.remove("hidden");
    document.getElementById("ai-result-content").innerHTML=`<div class="progress-bar-wrap"><div class="progress-bar-fill indeterminate"></div></div><p class="info-text mt-8">AI is processing…</p>`;
    try {
      const r=await post("/ai_analysis/query",{prompt,case_id:caseId,examiner,mode,api_key:apiKey});
      btn.disabled=false; btn.textContent="🤖 Run AI Analysis";
      if (!r.success){
        document.getElementById("ai-result-content").innerHTML=`<div class="alert alert-error">AI Error: ${esc(r.error||"Unknown")}<br><br>
          ${r.error?.includes("disabled")?"→ Go to Settings → AI Analysis Mode to configure AI.":r.error?.includes("not installed")?"→ Run the install command shown above.":""}</div>`;
        return;
      }
      appLog("AI analysis complete ("+esc(r.mode)+")", "success");
      const text=(r.response_text||"").replace(/\n/g,"<br>").replace(/\*\*(.*?)\*\*/g,"<strong>$1</strong>");
      document.getElementById("ai-result-content").innerHTML=`
        <div class="info-text" style="margin-bottom:12px">Model: <code>${esc(r.model_used||"unknown")}</code> — Mode: <code>${esc(r.mode)}</code> — Tokens: ${r.tokens_used||"—"}</div>
        <div class="alert alert-warning" style="margin-bottom:12px">⚠️ AI-generated analysis. Every claim below must be independently verified against the source artifacts.</div>
        <div style="background:var(--bg-medium);border:1px solid var(--border);border-radius:6px;padding:16px 20px;line-height:1.8;color:var(--text);font-size:13px">${text}</div>`;
    } catch(e){btn.disabled=false;btn.textContent="🤖 Run AI Analysis";document.getElementById("ai-result-content").innerHTML=`<div class="alert alert-error">Failed: ${esc(e.message)}</div>`;}
  }
  function esc(s){return String(s??"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");}
  return {load,runQuery};
})();
