"""
DFIR Toolkit - Configuration
Portable mode: all data saved next to the tool folder.
"""
import os
import sys
from pathlib import Path

# ── Paths ────────────────────────────────────────────────────────────────────
# Portable: always relative to project root
_BACKEND_DIR = Path(__file__).parent          # backend/
PROJECT_ROOT  = _BACKEND_DIR.parent           # DFIR-Toolkit/

EVIDENCE_DIR  = PROJECT_ROOT / "evidence"
REPORTS_DIR   = PROJECT_ROOT / "reports"
LOGS_DIR      = PROJECT_ROOT / "logs"
TEMP_DIR      = PROJECT_ROOT / "temp"
DB_PATH       = PROJECT_ROOT / "dfir_toolkit.db"
TEMPLATES_DIR = _BACKEND_DIR / "templates"

# Ensure runtime directories exist
for _d in (EVIDENCE_DIR, REPORTS_DIR, LOGS_DIR, TEMP_DIR):
    _d.mkdir(parents=True, exist_ok=True)

# ── Server ───────────────────────────────────────────────────────────────────
BACKEND_HOST = "127.0.0.1"
BACKEND_PORT = 7731

# ── Tool metadata ─────────────────────────────────────────────────────────────
TOOL_NAME    = "DFIR Toolkit"
TOOL_VERSION = "1.0.0"
TOOL_STAGE   = "Complete — All Stages (1-6)"

# ── Hashing ──────────────────────────────────────────────────────────────────
HASH_CHUNK_SIZE = 64 * 1024   # 64 KB chunks for streaming hash

# ── AI settings ──────────────────────────────────────────────────────────────
AI_MODE          = os.getenv("DFIR_AI_MODE", "disabled")   # disabled | openai | anthropic | local
AI_OPENAI_KEY    = os.getenv("OPENAI_API_KEY", "")
AI_ANTHROPIC_KEY = os.getenv("ANTHROPIC_API_KEY", "")
AI_LOCAL_URL     = os.getenv("DFIR_LOCAL_AI_URL", "http://localhost:11434")  # Ollama default

# ── Severity levels ──────────────────────────────────────────────────────────
SEVERITY = {
    "info":     {"label": "Info",     "color": "#3b82f6", "score": 0},
    "low":      {"label": "Low",      "color": "#22c55e", "score": 1},
    "medium":   {"label": "Medium",   "color": "#f59e0b", "score": 2},
    "high":     {"label": "High",     "color": "#ef4444", "score": 3},
    "critical": {"label": "Critical", "color": "#a855f7", "score": 4},
}

# ── Module registry ──────────────────────────────────────────────────────────
MODULES = {
    "ram_capture":   {"name": "RAM Capture",       "stage": 2, "status": "ready"},
    "ram_analysis":  {"name": "RAM Analysis",      "stage": 2, "status": "ready"},
    "disk_imaging":  {"name": "Disk Imaging",       "stage": 3, "status": "ready"},
    "disk_analysis": {"name": "Disk Analysis",     "stage": 3, "status": "ready"},
    "filesystems":   {"name": "File System",        "stage": 4, "status": "ready"},
    "data_recovery": {"name": "Data Recovery",     "stage": 4, "status": "ready"},
    "data_carving":  {"name": "Data Carving",       "stage": 4, "status": "ready"},
    "reporting":     {"name": "Reporting",          "stage": 5, "status": "ready"},
    "ai_analysis":   {"name": "AI Analysis",        "stage": 5, "status": "ready"},
}
