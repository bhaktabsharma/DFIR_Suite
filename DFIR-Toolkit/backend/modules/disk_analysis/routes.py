"""DFIR Toolkit - Disk Analysis API Routes"""
from fastapi import APIRouter, HTTPException, BackgroundTasks
from pydantic import BaseModel
from pathlib import Path
from backend.modules.disk_analysis.engine import (
    detect_image_format, parse_partition_table, extract_artifacts, analyze_image
)

router = APIRouter(prefix="/disk_analysis", tags=["Disk Analysis"])
_jobs: dict = {}

class AnalysisRequest(BaseModel):
    image_path: str
    case_id:    str
    examiner:   str

class PartitionRequest(BaseModel):
    image_path:        str
    partition_offset:  int = 0
    case_id:           str = ""
    examiner:          str = ""

@router.get("/status")
def status():
    return {"module": "disk_analysis", "status": "ready", "stage": 3}

@router.post("/detect")
def detect(req: AnalysisRequest):
    return detect_image_format(req.image_path)

@router.post("/partitions")
def get_partitions(req: AnalysisRequest):
    if not Path(req.image_path).exists():
        raise HTTPException(404, f"Image not found: {req.image_path}")
    return parse_partition_table(req.image_path)

@router.post("/analyze")
def start_analysis(req: AnalysisRequest, background_tasks: BackgroundTasks):
    job_id = f"{req.case_id}_{Path(req.image_path).name}"
    if job_id in _jobs and _jobs[job_id]["running"]:
        raise HTTPException(409, "Analysis already running.")
    if not Path(req.image_path).exists():
        raise HTTPException(404, f"Image not found: {req.image_path}")
    _jobs[job_id] = {"running": True, "progress": {"message": "Analyzing…"}, "result": None}
    def run():
        result = analyze_image(req.image_path, req.case_id, req.examiner)
        _jobs[job_id]["running"] = False
        _jobs[job_id]["result"]  = result
    background_tasks.add_task(run)
    return {"started": True, "job_id": job_id}

@router.get("/result/{job_id:path}")
def get_result(job_id: str):
    job = _jobs.get(job_id)
    if not job: raise HTTPException(404, "No analysis job found.")
    return {"job_id": job_id, "running": job["running"],
            "result": job["result"] if not job["running"] else None}

@router.post("/artifacts")
def extract(req: PartitionRequest, background_tasks: BackgroundTasks):
    if not Path(req.image_path).exists():
        raise HTTPException(404, f"Image not found: {req.image_path}")
    job_id = f"artifacts_{req.image_path}_{req.partition_offset}"
    _jobs[job_id] = {"running": True, "result": None}
    def run():
        result = extract_artifacts(req.image_path, req.partition_offset, req.case_id, req.examiner)
        _jobs[job_id]["running"] = False
        _jobs[job_id]["result"]  = result
    background_tasks.add_task(run)
    return {"started": True, "job_id": job_id}
