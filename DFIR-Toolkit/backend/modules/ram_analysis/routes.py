"""
DFIR Toolkit - RAM Analysis API Routes
"""
from fastapi import APIRouter, HTTPException, BackgroundTasks
from pydantic import BaseModel
from typing import Optional, List
from pathlib import Path

from backend.modules.ram_analysis.engine import (
    check_volatility, analyze_dump
)

router = APIRouter(prefix="/ram_analysis", tags=["RAM Analysis"])
_analysis_jobs: dict = {}

class AnalysisRequest(BaseModel):
    dump_path: str
    case_id:   str
    examiner:  str
    plugins:   Optional[List[str]] = None
    profile:   str = "auto"

@router.get("/status")
def module_status():
    vol = check_volatility()
    return {
        "module":      "ram_analysis",
        "status":      "ready",
        "stage":       2,
        "volatility":  vol,
        "engine":      "volatility3" if vol["available"] else "builtin_heuristic",
    }

@router.post("/analyze")
def start_analysis(req: AnalysisRequest, background_tasks: BackgroundTasks):
    job_id = f"{req.case_id}_{Path(req.dump_path).name}"
    if job_id in _analysis_jobs and _analysis_jobs[job_id]["running"]:
        raise HTTPException(409, "Analysis already running for this dump.")
    if not Path(req.dump_path).exists():
        raise HTTPException(404, f"Dump file not found: {req.dump_path}")

    _analysis_jobs[job_id] = {
        "running":  True,
        "progress": {"status": "analyzing", "message": "Starting analysis…"},
        "result":   None,
    }

    def run():
        def on_progress(msg):
            _analysis_jobs[job_id]["progress"]["message"] = msg
        result = analyze_dump(
            dump_path=req.dump_path, case_id=req.case_id,
            examiner=req.examiner, plugins=req.plugins, profile=req.profile
        )
        _analysis_jobs[job_id]["running"] = False
        _analysis_jobs[job_id]["result"]  = result

    background_tasks.add_task(run)
    return {"started": True, "job_id": job_id, "dump_path": req.dump_path}

@router.get("/result/{job_id:path}")
def get_result(job_id: str):
    job = _analysis_jobs.get(job_id)
    if not job:
        raise HTTPException(404, "No analysis job found.")
    return {
        "job_id":  job_id,
        "running": job["running"],
        "progress": job["progress"],
        "result":  job["result"] if not job["running"] else None,
    }

@router.get("/volatility")
def volatility_check():
    return check_volatility()
