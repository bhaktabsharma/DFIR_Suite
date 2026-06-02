"""DFIR Toolkit - Timeline Routes"""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import Optional
from backend.modules.timeline.engine import build_case_timeline, merge_analysis_into_timeline

router = APIRouter(prefix="/timeline", tags=["Timeline"])

class TimelineRequest(BaseModel):
    case_id: str

class MergeRequest(BaseModel):
    case_id:       str
    analysis_type: str   # "ram" | "disk"
    analysis_data: dict

@router.get("/status")
def status():
    return {"module": "timeline", "status": "ready"}

@router.post("/build")
def build_timeline(req: TimelineRequest):
    result = build_case_timeline(req.case_id)
    if not result["success"]:
        raise HTTPException(500, result.get("error","Failed"))
    return result

@router.post("/merge")
def merge_analysis(req: MergeRequest):
    base = build_case_timeline(req.case_id)
    return merge_analysis_into_timeline(base, req.analysis_type, req.analysis_data)
