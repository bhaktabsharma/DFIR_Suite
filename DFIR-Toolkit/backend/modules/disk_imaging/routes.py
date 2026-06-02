"""DFIR Toolkit - Disk Imaging API Routes"""
from fastapi import APIRouter, HTTPException, BackgroundTasks
from pydantic import BaseModel
from typing import Optional
from backend.core.evidence_manager import get_case_folder
from backend.modules.disk_imaging.engine import (
    list_physical_disks, create_image, verify_image
)

router = APIRouter(prefix="/disk_imaging", tags=["Disk Imaging"])
_imaging_jobs: dict = {}

class ImagingRequest(BaseModel):
    source_device: str
    case_id:       str
    examiner:      str
    image_format:  str = "raw"
    mode:          str = "full"
    block_size:    int = 524288
    notes:         str = ""

class VerifyRequest(BaseModel):
    image_path:      str
    expected_sha256: str

@router.get("/status")
def status():
    return {"module": "disk_imaging", "status": "ready", "stage": 3}

@router.get("/disks")
def list_disks():
    return {"disks": list_physical_disks()}

@router.post("/image")
def start_imaging(req: ImagingRequest, background_tasks: BackgroundTasks):
    job_id = f"{req.case_id}_{req.source_device.replace('/','_')}"
    if job_id in _imaging_jobs and _imaging_jobs[job_id]["running"]:
        raise HTTPException(409, "Imaging already running for this device/case.")
    case_folder = get_case_folder(req.case_id)
    output_dir  = str(case_folder / "disk_images")
    _imaging_jobs[job_id] = {"running": True,
        "progress": {"status":"starting","percent":0,"message":"Initializing…"}, "result": None}
    def run():
        def on_progress(p): _imaging_jobs[job_id]["progress"] = p
        result = create_image(source_device=req.source_device, output_dir=output_dir,
            case_id=req.case_id, examiner=req.examiner, image_format=req.image_format,
            mode=req.mode, block_size=req.block_size, notes=req.notes, progress_cb=on_progress)
        _imaging_jobs[job_id]["running"] = False
        _imaging_jobs[job_id]["result"]  = result
    background_tasks.add_task(run)
    return {"started": True, "job_id": job_id, "output_dir": output_dir}

@router.get("/progress/{job_id:path}")
def get_progress(job_id: str):
    job = _imaging_jobs.get(job_id)
    if not job: raise HTTPException(404, "No imaging job found.")
    return {"job_id": job_id, "running": job["running"],
            "progress": job["progress"], "result": job["result"] if not job["running"] else None}

@router.post("/verify")
def verify(req: VerifyRequest):
    return verify_image(req.image_path, req.expected_sha256)
