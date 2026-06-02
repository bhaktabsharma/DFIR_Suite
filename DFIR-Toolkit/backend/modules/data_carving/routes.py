"""DFIR Toolkit - Data Carving Routes"""
from fastapi import APIRouter, HTTPException, BackgroundTasks
from pydantic import BaseModel
from typing import Optional, List
from pathlib import Path
from backend.core.evidence_manager import get_case_folder
from backend.modules.data_carving.engine import carve_image, get_all_signatures, add_custom_signature

router = APIRouter(prefix="/data_carving", tags=["Data Carving"])
_jobs: dict = {}

class CarvingRequest(BaseModel):
    image_path:  str
    case_id:     str
    examiner:    str
    file_types:  Optional[List[str]] = None
    offset:      int = 0
    max_files:   int = 10000

class CustomSigRequest(BaseModel):
    name:        str
    header_hex:  str
    ext:         str
    desc:        str = ""
    footer_hex:  str = ""
    max_size_mb: int = 10

@router.get("/status")
def status(): return {"module": "data_carving", "status": "ready", "stage": 4}

@router.get("/signatures")
def list_sigs(): return {"signatures": get_all_signatures()}

@router.post("/signatures/custom")
def add_sig(req: CustomSigRequest):
    add_custom_signature(req.name, req.header_hex, req.ext, req.desc, req.footer_hex, req.max_size_mb)
    return {"added": req.name}

@router.post("/carve")
def start_carving(req: CarvingRequest, background_tasks: BackgroundTasks):
    if not Path(req.image_path).exists():
        raise HTTPException(404, "Image not found")
    job_id     = f"carve_{req.case_id}_{Path(req.image_path).name}"
    output_dir = str(get_case_folder(req.case_id) / "carved_files")
    _jobs[job_id] = {"running": True, "progress": {"percent":0,"message":"Starting…","found":0}, "result": None}
    def run():
        def cb(p): _jobs[job_id]["progress"] = p
        result = carve_image(req.image_path, output_dir, req.case_id, req.examiner,
                             req.file_types, req.offset, req.max_files, cb)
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
