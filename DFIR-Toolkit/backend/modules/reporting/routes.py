"""DFIR Toolkit - Reporting Routes"""
from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel
from typing import Optional, List
from pathlib import Path
from backend.modules.reporting.engine import generate_report

router = APIRouter(prefix="/reporting", tags=["Reporting"])

class ReportRequest(BaseModel):
    case_id:       str
    examiner:      str
    formats:       List[str] = ["html"]
    analysis_data: Optional[dict] = None

@router.get("/status")
def status(): return {"module": "reporting", "status": "ready", "stage": 5}

@router.post("/generate")
def generate(req: ReportRequest):
    result = generate_report(req.case_id, req.examiner, req.formats, req.analysis_data)
    if not result["success"]:
        raise HTTPException(500, result.get("error", "Report generation failed"))
    return result

@router.get("/download")
def download(path: str):
    p = Path(path)
    if not p.exists(): raise HTTPException(404, "Report file not found")
    return FileResponse(str(p), filename=p.name,
        media_type="application/pdf" if p.suffix==".pdf" else "text/html")
