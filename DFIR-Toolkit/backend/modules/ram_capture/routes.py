"""
DFIR Toolkit - RAM Capture API Routes
"""
import asyncio
from fastapi import APIRouter, HTTPException, BackgroundTasks
from pydantic import BaseModel
from typing import Optional

from backend.core.evidence_manager import get_case_folder
from backend.modules.ram_capture.engine import (
    check_admin, detect_capture_tools, get_memory_info, capture_ram
)

router = APIRouter(prefix="/ram_capture", tags=["RAM Capture"])
_capture_jobs: dict = {}

class CaptureRequest(BaseModel):
    case_id:  str
    examiner: str
    tool:     str = "auto"
    notes:    str = ""

@router.get("/status")
def module_status():
    return {"module": "ram_capture", "status": "ready", "stage": 2}

@router.get("/check")
def preflight_check():
    admin    = check_admin()
    tools    = detect_capture_tools()
    mem      = get_memory_info()
    has_tool = any(t["available"] for t in tools.values())
    issues   = []
    if not admin["is_admin"]:
        issues.append({"severity": "critical", "message": "No administrator privileges.",
                       "fix": "Restart as Administrator."})
    if not has_tool:
        issues.append({"severity": "high", "message": "No capture tool found in tools/ directory.",
                       "fix": "Download WinPmem and place winpmem.exe in backend/modules/ram_capture/tools/"})
    return {"ready": admin["is_admin"] and has_tool, "admin": admin,
            "tools": tools, "memory": mem, "issues": issues,
            "legal_note": "Only capture RAM from systems you own or have explicit written authorization to examine."}

@router.post("/capture")
def start_capture(req: CaptureRequest, background_tasks: BackgroundTasks):
    if req.case_id in _capture_jobs and _capture_jobs[req.case_id]["running"]:
        raise HTTPException(409, f"Capture already running for case {req.case_id}.")
    case_folder = get_case_folder(req.case_id)
    output_dir  = str(case_folder / "ram_captures")
    _capture_jobs[req.case_id] = {"running": True,
        "progress": {"status": "starting", "percent": 0, "message": "Initializing…"}, "result": None}
    def run():
        def on_progress(p):
            _capture_jobs[req.case_id]["progress"] = p
        result = capture_ram(output_dir=output_dir, case_id=req.case_id,
                             examiner=req.examiner, tool=req.tool, notes=req.notes, progress_cb=on_progress)
        _capture_jobs[req.case_id]["running"] = False
        _capture_jobs[req.case_id]["result"]  = result
    background_tasks.add_task(run)
    return {"started": True, "case_id": req.case_id, "output_dir": output_dir}

@router.get("/progress/{case_id}")
def get_progress(case_id: str):
    job = _capture_jobs.get(case_id)
    if not job:
        raise HTTPException(404, "No capture job found.")
    return {"case_id": case_id, "running": job["running"],
            "progress": job["progress"], "result": job["result"] if not job["running"] else None}

@router.get("/memory-info")
def memory_info():
    return get_memory_info()

@router.get("/tools")
def list_tools():
    from backend.modules.ram_capture.engine import TOOLS_DIR
    return {"tools": detect_capture_tools(), "admin": check_admin(), "tools_dir": str(TOOLS_DIR)}
