"""DFIR Toolkit - File System Analysis Routes"""
from fastapi import APIRouter, HTTPException, BackgroundTasks
from pydantic import BaseModel
from typing import Optional
from pathlib import Path
from backend.modules.filesystems.engine import analyze_filesystem

router = APIRouter(prefix="/filesystems", tags=["File System"])
_jobs: dict = {}

class FsRequest(BaseModel):
    image_path: str
    offset:     int = 0
    case_id:    Optional[str] = None
    examiner:   Optional[str] = None

@router.get("/status")
def status(): return {"module":"filesystems","status":"ready","stage":4}

@router.post("/analyze")
def start_fs_analysis(req: FsRequest, background_tasks: BackgroundTasks):
    if not Path(req.image_path).exists():
        raise HTTPException(404, "Image not found")
    job_id = f"fs_{req.image_path}_{req.offset}"
    _jobs[job_id] = {"running": True, "result": None}
    def run():
        result = analyze_filesystem(req.image_path, req.offset, req.case_id, req.examiner)
        _jobs[job_id]["running"] = False
        _jobs[job_id]["result"]  = result
    background_tasks.add_task(run)
    return {"started": True, "job_id": job_id}

@router.get("/result/{job_id:path}")
def get_result(job_id: str):
    job = _jobs.get(job_id)
    if not job: raise HTTPException(404, "No job found.")
    return {"job_id": job_id, "running": job["running"],
            "result": job["result"] if not job["running"] else None}
