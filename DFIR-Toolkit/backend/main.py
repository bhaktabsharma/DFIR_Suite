"""
DFIR Toolkit - Main Backend Server
FastAPI server running on localhost:7731
Serves all forensic module APIs to the Electron frontend.
"""
import sys
import os
import secrets

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI, HTTPException, Body, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from typing import Optional
from datetime import datetime, timezone
import platform
import psutil

from backend.config import TOOL_NAME, TOOL_VERSION, TOOL_STAGE, BACKEND_HOST, BACKEND_PORT, MODULES
from backend.core.database import init_db
from backend.core.audit_logger import log_action, get_audit_log, get_log_count
from backend.core.evidence_manager import (
    create_case, get_case, list_cases, update_case, delete_case,
    register_evidence, list_evidence, get_evidence_item, get_case_stats
)
from backend.core.hash_manager import hash_file, verify_file, hash_bytes

# Module routers
from backend.modules.ram_capture.routes   import router as ram_capture_router
from backend.modules.ram_analysis.routes  import router as ram_analysis_router
from backend.modules.disk_imaging.routes  import router as disk_imaging_router
from backend.modules.disk_analysis.routes import router as disk_analysis_router
from backend.modules.filesystems.routes   import router as filesystems_router
from backend.modules.data_recovery.routes import router as data_recovery_router
from backend.modules.data_carving.routes  import router as data_carving_router
from backend.modules.reporting.routes     import router as reporting_router
from backend.modules.ai_analysis.routes   import router as ai_analysis_router
from backend.modules.timeline.routes      import router as timeline_router

# ── App Setup ─────────────────────────────────────────────────────────────────
app = FastAPI(
    title=TOOL_NAME,
    version=TOOL_VERSION,
    description="Digital Forensics All-in-One Toolkit - Backend API",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:7731",
        "http://localhost:7731",
        "null",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-DFIR-Token"],
)


@app.middleware("http")
async def require_launch_token(request: Request, call_next):
    """Enforce per-launch X-DFIR-Token when DFIR_API_TOKEN is configured."""
    expected = os.environ.get("DFIR_API_TOKEN", "")
    if expected and request.url.path.startswith("/api") and request.url.path != "/api/health" and request.method != "OPTIONS":
        provided = request.headers.get("X-DFIR-Token", "")
        if not provided or not secrets.compare_digest(provided, expected):
            return JSONResponse(status_code=401, content={"detail": "Invalid or missing X-DFIR-Token"})
    return await call_next(request)

# ── Register Module Routers ───────────────────────────────────────────────────
for router in [
    ram_capture_router, ram_analysis_router,
    disk_imaging_router, disk_analysis_router,
    filesystems_router, data_recovery_router, data_carving_router,
    reporting_router, ai_analysis_router, timeline_router,
]:
    app.include_router(router, prefix="/api")

# ── Startup ───────────────────────────────────────────────────────────────────
@app.on_event("startup")
async def startup_event():
    init_db()
    log_action("server_start", "core", "info",
               details=f"{TOOL_NAME} v{TOOL_VERSION} started on {BACKEND_HOST}:{BACKEND_PORT}")
    print(f"\n{'='*55}")
    print(f"  {TOOL_NAME} v{TOOL_VERSION}")
    print(f"  {TOOL_STAGE}")
    print(f"  Backend: http://{BACKEND_HOST}:{BACKEND_PORT}")
    print(f"{'='*55}\n")


# ── Core Routes ───────────────────────────────────────────────────────────────

@app.get("/api/health")
def health():
    """Health check — Electron polls this to know the backend is ready."""
    return {
        "status":  "ok",
        "name":    TOOL_NAME,
        "version": TOOL_VERSION,
        "stage":   TOOL_STAGE,
        "time":    datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/system")
def system_info():
    """Return basic system information."""
    vm   = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    return {
        "os":           platform.system(),
        "os_version":   platform.version(),
        "hostname":     platform.node(),
        "python":       platform.python_version(),
        "cpu_count":    psutil.cpu_count(),
        "cpu_percent":  psutil.cpu_percent(interval=0.1),
        "ram_total":    vm.total,
        "ram_used":     vm.used,
        "ram_percent":  vm.percent,
        "disk_total":   disk.total,
        "disk_used":    disk.used,
        "disk_percent": disk.percent,
        "modules":      MODULES,
    }


# ── Case Routes ───────────────────────────────────────────────────────────────

class CaseCreateRequest(BaseModel):
    name:        str
    examiner:    str
    description: str = ""
    case_number: str = ""
    client:      str = ""


class CaseUpdateRequest(BaseModel):
    name:        Optional[str] = None
    description: Optional[str] = None
    status:      Optional[str] = None
    case_number: Optional[str] = None
    client:      Optional[str] = None


@app.post("/api/cases", status_code=201)
def api_create_case(req: CaseCreateRequest):
    return create_case(**req.dict())


@app.get("/api/cases")
def api_list_cases(status: Optional[str] = None):
    return list_cases(status)


@app.get("/api/cases/{case_id}")
def api_get_case(case_id: str):
    case = get_case(case_id)
    if not case:
        raise HTTPException(404, "Case not found")
    case["stats"] = get_case_stats(case_id)
    return case


@app.patch("/api/cases/{case_id}")
def api_update_case(case_id: str, req: CaseUpdateRequest):
    updated = update_case(case_id, **{k: v for k, v in req.dict().items() if v is not None})
    if not updated:
        raise HTTPException(404, "Case not found")
    return updated


@app.delete("/api/cases/{case_id}")
def api_delete_case(case_id: str, examiner: str = "unknown"):
    return {"deleted": delete_case(case_id, examiner)}


# ── Evidence Routes ───────────────────────────────────────────────────────────

@app.get("/api/cases/{case_id}/evidence")
def api_list_evidence(case_id: str):
    return list_evidence(case_id)


@app.get("/api/evidence/{evidence_id}")
def api_get_evidence(evidence_id: str):
    item = get_evidence_item(evidence_id)
    if not item:
        raise HTTPException(404, "Evidence item not found")
    return item


# ── Audit Log Routes ──────────────────────────────────────────────────────────

@app.get("/api/audit")
def api_audit_log(
    case_id: Optional[str] = None,
    module:  Optional[str] = None,
    limit:   int = 100,
    offset:  int = 0,
):
    return {
        "entries": get_audit_log(case_id, module, limit, offset),
        "total":   get_log_count(case_id),
    }


# ── Hash Routes ───────────────────────────────────────────────────────────────

class HashRequest(BaseModel):
    file_path: str
    case_id:   Optional[str] = None
    note:      str = ""


class VerifyRequest(BaseModel):
    file_path:       str
    expected_sha256: str


@app.post("/api/hash")
def api_hash_file(req: HashRequest):
    try:
        result = hash_file(req.file_path, req.case_id, req.note)
        return result.to_dict()
    except FileNotFoundError as e:
        raise HTTPException(404, str(e))
    except Exception as e:
        raise HTTPException(500, str(e))


@app.post("/api/hash/verify")
def api_verify_hash(req: VerifyRequest):
    try:
        return verify_file(req.file_path, req.expected_sha256)
    except FileNotFoundError as e:
        raise HTTPException(404, str(e))


# ── Settings Routes ───────────────────────────────────────────────────────────

@app.get("/api/settings")
def api_get_settings():
    from backend.core.database import get_db
    with get_db() as conn:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
    return {r["key"]: r["value"] for r in rows}


@app.post("/api/settings")
def api_save_settings(settings: dict = Body(...)):
    from backend.core.database import get_db
    now = datetime.now(timezone.utc).isoformat()
    with get_db() as conn:
        for key, value in settings.items():
            conn.execute(
                "INSERT INTO settings(key, value, updated_at) VALUES(?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                (key, str(value), now)
            )
    return {"saved": True}


# ── Entry Point ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend.main:app", host=BACKEND_HOST, port=BACKEND_PORT, reload=False)
