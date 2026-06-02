/**
 * DFIR Toolkit - Main App
 * Fixed: window.state, loadSettings crash, selectCase quotes, renderComingPages
 */

// ── Global State (var so window.state works) ──────────────────────
var state = {
  activePage:    "dashboard",
  activeCase:    null,
  activeCaseName: null,
  logOpen:       false,
  legalAccepted: false,
  settings:      {},   // settings cached in memory
};

// ── Init ──────────────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", async () => {
  if (localStorage.getItem("dfir_legal_accepted")) {
    acceptLegal(true);
  }
});

function acceptLegal(silent = false) {
  localStorage.setItem("dfir_legal_accepted", "1");
  document.getElementById("legal-modal").classList.add("hidden");
  document.getElementById("app").classList.remove("hidden");
  state.legalAccepted = true;
  initApp();
}

async function initApp() {
  appLog("DFIR Toolkit starting…", "info");
  try {
    const v = await window.dfir?.getAppVersion();
    if (v) document.getElementById("app-version").textContent = `v${v}`;
  } catch {}

  // Load settings into memory (not DOM — page may not exist yet)
  await loadSettingsIntoMemory();
  await loadDashboard();

  // Pre-fill sidebar examiner hint if saved
  if (state.settings.examiner) {
    appLog(`Examiner: ${state.settings.examiner}`, "info");
  }
  appLog("Ready — all modules operational.", "success");
}

// ── Load settings into memory only ────────────────────────────────
async function loadSettingsIntoMemory() {
  try {
    const s = await fetch("http://127.0.0.1:7731/api/settings").then(r => r.json());
    state.settings = s || {};
  } catch {}
}

// ── Navigation ────────────────────────────────────────────────────
function navigate(page) {
  document.querySelectorAll(".page").forEach(p => p.classList.remove("active"));
  document.querySelectorAll(".nav-item").forEach(n => n.classList.remove("active"));

  const pageEl = document.getElementById(`page-${page}`);
  if (pageEl) pageEl.classList.add("active");

  const navEl = document.querySelector(`[data-page="${page}"]`);
  if (navEl) navEl.classList.add("active");

  state.activePage = page;

  switch (page) {
    case "dashboard":    loadDashboard();              break;
    case "cases":        loadCasesPage();              break;
    case "audit":        loadAuditLog();               break;
    case "settings":     window.settingsPage?.load();  break;
    case "ram_capture":  window.ramCapture?.load();    break;
    case "ram_analysis": window.ramAnalysis?.load();   break;
    case "disk_imaging":  window.diskImaging?.load();  break;
    case "disk_analysis": window.diskAnalysis?.load(); break;
    case "filesystems":   window.filesystems?.load();  break;
    case "data_recovery": window.dataRecovery?.load(); break;
    case "data_carving":  window.dataCarving?.load();  break;
    case "reporting":     window.reporting?.load();    break;
    case "ai_analysis":   window.aiAnalysis?.load();   break;
    case "timeline":      window.timelinePage?.load(); break;
    case "evidence":      window.evidencePage?.load(); break;
    case "hash_checker":  window.hashChecker?.load();  break;
  }
}

// ── Log Panel ─────────────────────────────────────────────────────
function toggleLogPanel() {
  const panel = document.getElementById("log-panel");
  const icon  = document.getElementById("log-toggle-icon");
  state.logOpen = !state.logOpen;
  panel.classList.toggle("open", state.logOpen);
  icon.textContent = state.logOpen ? "▲" : "▼";
}

function appLog(message, type = "info") {
  const container = document.getElementById("log-entries");
  if (!container) return;
  const ts    = new Date().toLocaleTimeString();
  const entry = document.createElement("div");
  entry.className   = `log-entry log-${type}`;
  entry.textContent = `[${ts}] ${message}`;
  container.appendChild(entry);
  container.scrollTop = container.scrollHeight;
}

// ── Modals ────────────────────────────────────────────────────────
function openModal(id) {
  const el = document.getElementById(id);
  if (el) el.classList.remove("hidden");
}

function closeModal(id) {
  const el = document.getElementById(id);
  if (el) el.classList.add("hidden");
}

// ── Dashboard ─────────────────────────────────────────────────────
async function loadDashboard() {
  await Promise.all([loadDashCases(), loadSystemInfo(), renderModuleGrid(), loadDashStats()]);
}

async function loadDashStats() {
  try {
    const cases = await fetch("http://127.0.0.1:7731/api/cases").then(r => r.json());
    const audit = await fetch("http://127.0.0.1:7731/api/audit?limit=1").then(r => r.json());
    const el1 = document.getElementById("stat-cases");
    const el2 = document.getElementById("stat-logs");
    if (el1) el1.textContent = Array.isArray(cases) ? cases.filter(c => c.status === "active").length : 0;
    if (el2) el2.textContent = audit.total || 0;
  } catch {}
}

async function loadDashCases() {
  try {
    const cases = await fetch("http://127.0.0.1:7731/api/cases").then(r => r.json());
    const tbody = document.getElementById("dash-cases-body");
    if (!tbody) return;
    if (!cases.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-row">No cases yet. Click "+ New Case" to begin.</td></tr>';
      return;
    }
    tbody.innerHTML = cases.slice(0, 5).map(c => `
      <tr>
        <td class="mono">${esc(c.id)}</td>
        <td><strong>${esc(c.name)}</strong></td>
        <td>${esc(c.examiner)}</td>
        <td><span class="badge badge-${c.status}">${c.status}</span></td>
        <td class="mono">${fmtDate(c.created_at)}</td>
        <td>
          <button class="btn btn-sm btn-ghost"
            onclick="selectCase(this.dataset.id, this.dataset.name)"
            data-id="${esc(c.id)}" data-name="${esc(c.name)}">Select</button>
          <button class="btn btn-sm btn-ghost" onclick="navigate('cases')">View All</button>
        </td>
      </tr>`).join("");
  } catch (e) {
    appLog("Failed to load cases: " + e.message, "error");
  }
}

async function loadSystemInfo() {
  try {
    const sys  = await fetch("http://127.0.0.1:7731/api/system").then(r => r.json());
    const grid = document.getElementById("sysinfo-grid");
    if (!grid) return;
    const items = [
      { label: "Operating System", value: `${sys.os} ${(sys.os_version||"").slice(0,30)}` },
      { label: "Hostname",         value: sys.hostname },
      { label: "Python",           value: sys.python },
      { label: "CPU Cores",        value: `${sys.cpu_count} cores (${sys.cpu_percent}% usage)` },
      { label: "RAM",              value: `${fmtBytes(sys.ram_used)} / ${fmtBytes(sys.ram_total)} (${sys.ram_percent}%)` },
      { label: "Disk",             value: `${fmtBytes(sys.disk_used)} / ${fmtBytes(sys.disk_total)} (${sys.disk_percent}%)` },
    ];
    grid.innerHTML = items.map(i => `
      <div class="sysinfo-card">
        <div class="sysinfo-label">${i.label}</div>
        <div class="sysinfo-value">${esc(String(i.value))}</div>
      </div>`).join("");
  } catch {}
}

function renderModuleGrid() {
  const modules = [
    { name: "Evidence Manager", icon: "🗂️", stage: 1, ready: true },
    { name: "Hash Manager",     icon: "🔒", stage: 1, ready: true },
    { name: "Audit Logger",     icon: "📋", stage: 1, ready: true },
    { name: "RAM Capture",      icon: "🧠", stage: 2, ready: true },
    { name: "RAM Analysis",     icon: "🔬", stage: 2, ready: true },
    { name: "Disk Imaging",     icon: "💽", stage: 3, ready: true },
    { name: "Disk Analysis",    icon: "🔍", stage: 3, ready: true },
    { name: "File System",      icon: "🗄️", stage: 4, ready: true },
    { name: "Data Recovery",    icon: "♻️", stage: 4, ready: true },
    { name: "Data Carving",     icon: "🪄", stage: 4, ready: true },
    { name: "Reporting",        icon: "📊", stage: 5, ready: true },
    { name: "AI Analysis",      icon: "🤖", stage: 5, ready: true },
    { name: "Timeline",         icon: "⏱️", stage: 6, ready: true },
    { name: "Evidence Viewer",  icon: "📦", stage: 6, ready: true },
    { name: "Hash Checker",     icon: "🔐", stage: 6, ready: true },
    { name: "Full CLI (17 cmds)",icon: "⌨️",stage: 6, ready: true },
    { name: "Plugin System",    icon: "🧩", stage: 6, ready: true },
  ];
  const grid = document.getElementById("module-grid");
  if (!grid) return;
  grid.innerHTML = modules.map(m => `
    <div class="module-card">
      <div class="module-card-icon">${m.icon}</div>
      <div class="module-card-name">${m.name}</div>
      <div class="module-card-stage">Stage ${m.stage}</div>
      <div class="module-status-bar">
        <div class="module-status-fill ${m.ready ? "fill-ready" : "fill-coming"}"></div>
      </div>
      <div class="module-status-label ${m.ready ? "text-success" : "text-coming"}">
        ${m.ready ? "✓ Ready" : "⏳ Coming"}
      </div>
    </div>`).join("");
}

// ── Cases Page ────────────────────────────────────────────────────
async function loadCasesPage() {
  try {
    const cases = await fetch("http://127.0.0.1:7731/api/cases").then(r => r.json());
    const tbody = document.getElementById("cases-table-body");
    if (!tbody) return;
    if (!cases.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="empty-row">No cases found. Create your first case.</td></tr>';
      return;
    }
    const rows = await Promise.all(cases.map(async c => {
      let evCount = "–";
      try {
        const data = await fetch(`http://127.0.0.1:7731/api/cases/${c.id}`).then(r => r.json());
        evCount = data.stats?.evidence_count ?? "–";
      } catch {}
      return `<tr>
        <td class="mono">${esc(c.id)}</td>
        <td><strong>${esc(c.name)}</strong></td>
        <td>${esc(c.examiner)}</td>
        <td class="mono">${esc(c.case_number || "–")}</td>
        <td><span class="badge badge-${c.status}">${c.status}</span></td>
        <td>${evCount}</td>
        <td class="mono">${fmtDate(c.created_at)}</td>
        <td>
          <button class="btn btn-sm btn-primary"
            onclick="selectCase(this.dataset.id, this.dataset.name)"
            data-id="${esc(c.id)}" data-name="${esc(c.name)}">Activate</button>
        </td>
      </tr>`;
    }));
    tbody.innerHTML = rows.join("");
  } catch (e) {
    appLog("Failed to load cases: " + e.message, "error");
  }
}

// ── New Case ──────────────────────────────────────────────────────
async function submitNewCase() {
  const name     = document.getElementById("nc-name")?.value.trim();
  const examiner = document.getElementById("nc-examiner")?.value.trim();
  const number   = document.getElementById("nc-number")?.value.trim() || "";
  const client   = document.getElementById("nc-client")?.value.trim() || "";
  const desc     = document.getElementById("nc-desc")?.value.trim() || "";

  if (!name || !examiner) {
    alert("Case Name and Examiner Name are required.");
    return;
  }

  try {
    const res = await fetch("http://127.0.0.1:7731/api/cases", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, examiner, case_number: number, client, description: desc }),
    });
    if (!res.ok) {
      const err = await res.json();
      throw new Error(err.detail || `HTTP ${res.status}`);
    }
    const newCase = await res.json();
    closeModal("new-case-modal");
    selectCase(newCase.id, newCase.name);
    appLog(`Case created: [${newCase.id}] ${newCase.name}`, "success");
    // Clear form fields
    ["nc-name","nc-examiner","nc-number","nc-client","nc-desc"].forEach(id => {
      const el = document.getElementById(id);
      if (el) el.value = "";
    });
    await loadDashboard();
  } catch (e) {
    appLog("Failed to create case: " + e.message, "error");
    alert("Error creating case:\n" + e.message);
  }
}

// ── Case Selection ────────────────────────────────────────────────
function selectCase(caseId, caseName) {
  if (!caseId) return;
  state.activeCase     = caseId;
  state.activeCaseName = caseName;

  const nameEl = document.getElementById("sidebar-case-name");
  const idEl   = document.getElementById("sidebar-case-id");
  if (nameEl) nameEl.textContent = caseName;
  if (idEl)   idEl.textContent   = `ID: ${caseId}`;

  appLog(`Active case: [${caseId}] ${caseName}`, "info");

  // Refresh current page if it uses case context
  const page = state.activePage;
  if (["timeline","evidence","reporting","ai_analysis"].includes(page)) {
    navigate(page);
  }
}

// ── Audit Log ─────────────────────────────────────────────────────
async function loadAuditLog() {
  try {
    const data  = await fetch("http://127.0.0.1:7731/api/audit?limit=200").then(r => r.json());
    const tbody = document.getElementById("audit-table-body");
    if (!tbody) return;
    if (!data.entries?.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-row">No log entries yet.</td></tr>';
      return;
    }
    tbody.innerHTML = data.entries.map(e => `
      <tr>
        <td class="mono">${fmtDate(e.timestamp)}</td>
        <td class="mono">${esc(e.module)}</td>
        <td>${esc(e.action)}</td>
        <td><span class="badge badge-${e.status}">${e.status}</span></td>
        <td class="mono">${esc(e.case_id || "–")}</td>
        <td>${esc(e.examiner || "–")}</td>
        <td class="mono" style="max-width:200px;overflow:hidden;text-overflow:ellipsis"
          title="${esc(e.details||"")}">${esc((e.details||"").slice(0,60))}</td>
      </tr>`).join("");
  } catch (e) {
    appLog("Failed to load audit log: " + e.message, "error");
  }
}

// ── Utilities ─────────────────────────────────────────────────────
function esc(str) {
  return String(str ?? "")
    .replace(/&/g,"&amp;").replace(/</g,"&lt;")
    .replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;");
}

function fmtDate(iso) {
  if (!iso) return "–";
  try { return new Date(iso).toLocaleString(); } catch { return iso; }
}

function fmtBytes(bytes) {
  if (!bytes) return "0 B";
  const units = ["B","KB","MB","GB","TB"];
  let i = 0;
  while (bytes >= 1024 && i < 4) { bytes /= 1024; i++; }
  return `${bytes.toFixed(1)} ${units[i]}`;
}
