/**
 * DFIR Toolkit - API Client
 * All communication with the Python FastAPI backend goes through here.
 */

const API_BASE = "http://127.0.0.1:7731/api";
let _cachedToken = null;

async function getAuthHeaders() {
  if (!_cachedToken && window.dfir?.getApiToken) {
    _cachedToken = await window.dfir.getApiToken();
  }
  const headers = { "Content-Type": "application/json" };
  if (_cachedToken) {
    headers["X-DFIR-Token"] = _cachedToken;
  }
  return headers;
}

async function apiCall(method, endpoint, body = null) {
  const options = {
    method,
    headers: await getAuthHeaders(),
  };
  if (body) options.body = JSON.stringify(body);
  try {
    const res  = await fetch(API_BASE + endpoint, options);
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    return data;
  } catch (err) {
    console.error(`[API] ${method} ${endpoint} failed:`, err.message);
    throw err;
  }
}

// ── Health ─────────────────────────────────────────────────────────
const api = {
  health:   ()             => apiCall("GET",   "/health"),
  system:   ()             => apiCall("GET",   "/system"),

  // Cases
  cases: {
    list:   (status)       => apiCall("GET",   `/cases${status ? "?status=" + status : ""}`),
    get:    (id)           => apiCall("GET",   `/cases/${id}`),
    create: (data)         => apiCall("POST",  "/cases", data),
    update: (id, data)     => apiCall("PATCH", `/cases/${id}`, data),
    delete: (id, examiner) => apiCall("DELETE",`/cases/${id}?examiner=${examiner}`),
  },

  // Evidence
  evidence: {
    list:   (caseId)       => apiCall("GET",   `/cases/${caseId}/evidence`),
    get:    (id)           => apiCall("GET",   `/evidence/${id}`),
  },

  // Audit
  audit: {
    list:   (params = {})  => {
      const q = new URLSearchParams(params).toString();
      return apiCall("GET", `/audit${q ? "?" + q : ""}`);
    },
  },

  // Hash
  hash: {
    compute: (filePath, caseId, note) =>
      apiCall("POST", "/hash", { file_path: filePath, case_id: caseId, note }),
    verify:  (filePath, expectedSha256) =>
      apiCall("POST", "/hash/verify", { file_path: filePath, expected_sha256: expectedSha256 }),
  },

  // Settings
  settings: {
    get:  ()       => apiCall("GET",  "/settings"),
    save: (data)   => apiCall("POST", "/settings", data),
  },

  // Module status
  module: {
    status: (modName) => apiCall("GET", `/${modName}/status`),
  },
};

window.api = api;
