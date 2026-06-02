"""DFIR Toolkit - Data Recovery Routes"""
from fastapi import APIRouter, HTTPException, BackgroundTasks
from pydantic import BaseModel
from pathlib import Path
from backend.core.evidence_manager import get_case_folder
from backend.modules.data_recovery.engine import auto_recover, recover_ntfs_deleted, recover_fat_deleted, recover_ext_deleted, _detect_fs

router = APIRouter(prefix="/data_recovery", tags=["Data Recovery"])
_jobs: dict = {}

class RecoveryRequest(BaseModel):
    image_path: str
    case_id:    str
    examiner:   str
    offset:     int = 0
    method:     str = "auto"

@router.get("/status")
def status(): return {"module": "data_recovery", "status": "ready", "stage": 4}

@router.post("/detect-fs")
def detect(req: RecoveryRequest):
    if not Path(req.image_path).exists():
        raise HTTPException(404, "Image not found")
    return {"fs_type": _detect_fs(req.image_path, req.offset)}

@router.post("/recover")
def start_recovery(req: RecoveryRequest, background_tasks: BackgroundTasks):
    if not Path(req.image_path).exists():
        raise HTTPException(404, "Image not found")
    job_id      = f"recovery_{req.case_id}_{Path(req.image_path).name}"
    output_dir  = str(get_case_folder(req.case_id) / "recovered_files")
    _jobs[job_id] = {"running": True, "progress": {"percent":0,"message":"Starting…"}, "result": None}
    def run():
        def cb(p): _jobs[job_id]["progress"] = p
        result = auto_recover(req.image_path, output_dir, req.case_id, req.examiner, req.offset, cb)
        _jobs[job_id]["running"] = False
        _jobs[job_id]["result"]  = result
    background_tasks.add_task(run)
    return {"started": True, "job_id": job_id, "output_dir": output_dir}

@router.get("/progress/{job_id:path}")
def get_progress(job_id: str):
    job = _jobs.get(job_id)
    if not job: raise HTTPException(404, "No job found.")
    return {"job_id": job_id, "running": job["running"],
            "progress": job["progress"], "result": job["result"] if not job["running"] else None}
