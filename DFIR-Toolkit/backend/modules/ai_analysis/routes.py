"""DFIR Toolkit - AI Analysis Routes"""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import Optional
from backend.modules.ai_analysis.engine import (
    query_ai, analyze_ram_findings, analyze_disk_findings,
    generate_executive_summary, generate_investigation_questions, get_ai_status
)

router = APIRouter(prefix="/ai_analysis", tags=["AI Analysis"])

class AiQueryRequest(BaseModel):
    prompt:   str
    case_id:  Optional[str] = None
    examiner: Optional[str] = None
    mode:     Optional[str] = None
    api_key:  Optional[str] = None

class AiAnalysisRequest(BaseModel):
    findings: dict
    case_id:  Optional[str] = None
    examiner: Optional[str] = None
    mode:     Optional[str] = None
    api_key:  Optional[str] = None

class SummaryRequest(BaseModel):
    case_id:      str
    examiner:     str
    all_findings: dict
    mode:         Optional[str] = None
    api_key:      Optional[str] = None

@router.get("/status")
def status(): return {"module":"ai_analysis","status":"ready","stage":5,"ai":get_ai_status()}

@router.get("/ai-status")
def ai_status(): return get_ai_status()

@router.post("/query")
def custom_query(req: AiQueryRequest):
    return query_ai(req.prompt, req.case_id, req.examiner, req.mode, api_key=req.api_key)

@router.post("/analyze-ram")
def analyze_ram(req: AiAnalysisRequest):
    return analyze_ram_findings(req.findings, req.case_id, req.examiner, req.mode, req.api_key)

@router.post("/analyze-disk")
def analyze_disk(req: AiAnalysisRequest):
    return analyze_disk_findings(req.findings, req.case_id, req.examiner, req.mode, req.api_key)

@router.post("/executive-summary")
def exec_summary(req: SummaryRequest):
    return generate_executive_summary(req.case_id, req.examiner, req.all_findings, req.mode, req.api_key)

@router.post("/investigation-questions")
def inv_questions(req: AiAnalysisRequest):
    return generate_investigation_questions(req.findings, req.case_id, req.examiner, req.mode, req.api_key)
