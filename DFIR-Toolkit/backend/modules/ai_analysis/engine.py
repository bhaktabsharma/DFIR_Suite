"""
DFIR Toolkit - AI Analysis Engine
Summarizes forensic artifacts and generates investigation insights using LLM.

Supported backends:
  - OpenAI (GPT-4o)
  - Anthropic (Claude)
  - Local (Ollama — any model)
  - Disabled (offline mode)

CRITICAL RULES:
  1. AI never invents evidence. It only summarizes parsed artifacts.
  2. Every AI conclusion references the exact source artifact.
  3. AI responses are clearly labeled as AI-generated analysis.
  4. All prompts include a strict grounding instruction.
"""
import json
import re
from datetime import datetime, timezone
from typing import Optional

from backend.config import AI_MODE, AI_OPENAI_KEY, AI_ANTHROPIC_KEY, AI_LOCAL_URL, TOOL_VERSION
from backend.core.audit_logger import log_action
from backend.core.database import get_db


# ── System Prompt (strict grounding) ─────────────────────────────────────────

SYSTEM_PROMPT = """You are a senior digital forensics analyst reviewing parsed forensic artifacts.

STRICT RULES:
1. Only summarize the artifacts provided. Never invent, assume, or fabricate evidence.
2. Every finding you state MUST reference the exact artifact source provided.
3. Use precise forensic language (IOC, TTPs, persistence, lateral movement, etc.)
4. Assign severity: Critical / High / Medium / Low / Informational
5. Always say "Based on the provided artifacts..." — never claim certainty beyond evidence.
6. If artifacts are insufficient to draw a conclusion, say so explicitly.
7. Structure your response as: Summary → Key Findings → Investigation Questions → Next Steps

You are assisting a forensic examiner. Your output becomes part of an official report.
"""


# ── AI Query ──────────────────────────────────────────────────────────────────

def query_ai(
    prompt:    str,
    case_id:   str = None,
    examiner:  str = None,
    mode:      str = None,     # override config mode
    model:     str = None,     # override default model
    api_key:   str = None,     # override config key
) -> dict:
    """
    Send a forensic analysis prompt to the configured AI backend.

    Returns
    -------
    dict with: success, response_text, model_used, tokens_used, timestamp
    """
    active_mode = mode or AI_MODE
    ts = datetime.now(timezone.utc).isoformat()

    log_action("ai_query_start", "ai_analysis", "info",
               case_id=case_id, examiner=examiner,
               details={"mode": active_mode, "prompt_len": len(prompt)})

    if active_mode == "disabled":
        return {
            "success":      False,
            "error":        "AI analysis is disabled. Enable it in Settings → AI Analysis Mode.",
            "mode":         "disabled",
            "timestamp":    ts,
        }

    try:
        if active_mode == "openai":
            result = _query_openai(prompt, api_key or AI_OPENAI_KEY, model or "gpt-4o")
        elif active_mode == "anthropic":
            result = _query_anthropic(prompt, api_key or AI_ANTHROPIC_KEY, model or "claude-sonnet-4-20250514")
        elif active_mode == "local":
            result = _query_ollama(prompt, model or "llama3")
        else:
            return {"success": False, "error": f"Unknown AI mode: {active_mode}", "timestamp": ts}

        result["timestamp"]   = ts
        result["mode"]        = active_mode
        result["tool_version"] = TOOL_VERSION

        log_action("ai_query_complete", "ai_analysis", "success",
                   case_id=case_id, examiner=examiner,
                   details={"mode": active_mode, "response_len": len(result.get("response_text",""))})

        return result

    except Exception as e:
        log_action("ai_query_error", "ai_analysis", "error",
                   case_id=case_id, examiner=examiner, details=str(e))
        return {"success": False, "error": str(e), "mode": active_mode, "timestamp": ts}


def _query_openai(prompt: str, api_key: str, model: str) -> dict:
    try:
        import openai
        client = openai.OpenAI(api_key=api_key)
        resp   = client.chat.completions.create(
            model    = model,
            messages = [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user",   "content": prompt},
            ],
            max_tokens  = 2000,
            temperature = 0.2,
        )
        return {
            "success":       True,
            "response_text": resp.choices[0].message.content,
            "model_used":    model,
            "tokens_used":   resp.usage.total_tokens if resp.usage else 0,
        }
    except ImportError:
        return {"success": False, "error": "openai package not installed: pip install openai"}
    except Exception as e:
        return {"success": False, "error": str(e)}


def _query_anthropic(prompt: str, api_key: str, model: str) -> dict:
    try:
        import anthropic
        client = anthropic.Anthropic(api_key=api_key)
        resp   = client.messages.create(
            model      = model,
            max_tokens = 2000,
            system     = SYSTEM_PROMPT,
            messages   = [{"role": "user", "content": prompt}],
        )
        return {
            "success":       True,
            "response_text": resp.content[0].text,
            "model_used":    model,
            "tokens_used":   resp.usage.input_tokens + resp.usage.output_tokens,
        }
    except ImportError:
        return {"success": False, "error": "anthropic package not installed: pip install anthropic"}
    except Exception as e:
        return {"success": False, "error": str(e)}


def _query_ollama(prompt: str, model: str) -> dict:
    try:
        import urllib.request, json as _json
        body = _json.dumps({"model": model, "prompt": SYSTEM_PROMPT + "\n\n" + prompt,
                            "stream": False}).encode()
        req  = urllib.request.Request(
            f"{AI_LOCAL_URL}/api/generate",
            data=body, method="POST",
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=120) as resp:
            data = _json.loads(resp.read())
        return {
            "success":       True,
            "response_text": data.get("response", ""),
            "model_used":    model,
            "tokens_used":   data.get("eval_count", 0),
        }
    except Exception as e:
        return {"success": False, "error": f"Ollama error ({AI_LOCAL_URL}): {e}"}


# ── Specialized Analysis Prompts ──────────────────────────────────────────────

def analyze_ram_findings(findings: dict, case_id: str = None, examiner: str = None,
                          mode: str = None, api_key: str = None) -> dict:
    """Generate AI summary of RAM analysis findings."""
    suspicious = findings.get("suspicious", [])[:20]
    summary    = findings.get("summary", {})
    urls       = findings.get("url_artifacts", {}).get("suspicious", [])[:10]
    ips        = findings.get("ip_artifacts", {}).get("public_ips", [])[:10]
    registry   = findings.get("registry_hints", {}).get("suspicious", [])[:10]

    prompt = f"""Analyze the following RAM (memory dump) forensic findings and provide an expert assessment.

FINDINGS SUMMARY:
- Overall Risk: {summary.get('overall_risk','unknown').upper()}
- Total Suspicious Indicators: {summary.get('total_findings', len(suspicious))}
- Critical: {summary.get('critical_count',0)} | High: {summary.get('high_count',0)} | Medium: {summary.get('medium_count',0)}
- URLs found in memory: {summary.get('urls_found',0)}
- Public IPs found: {summary.get('ips_found',0)}
- PE Executables in memory: {summary.get('pe_headers_found',0)}
- Registry persistence keys: {summary.get('registry_sus',0)}
- Crypto markers: {summary.get('crypto_markers',0)}

TOP SUSPICIOUS INDICATORS:
{json.dumps(suspicious[:10], indent=2)}

SUSPICIOUS URLS:
{json.dumps(urls, indent=2)}

PUBLIC IP ADDRESSES:
{json.dumps(ips, indent=2)}

REGISTRY PERSISTENCE KEYS:
{json.dumps(registry, indent=2)}

Based ONLY on the above artifacts, provide:
1. A concise executive summary (3-5 sentences)
2. Key forensic findings with severity assessment
3. Possible attack scenario or threat hypothesis (based solely on evidence)
4. 5 specific investigation questions the examiner should pursue
5. Recommended next steps
"""
    return query_ai(prompt, case_id, examiner, mode, api_key=api_key)


def analyze_disk_findings(findings: dict, case_id: str = None, examiner: str = None,
                           mode: str = None, api_key: str = None) -> dict:
    """Generate AI summary of disk analysis findings."""
    suspicious = findings.get("artifacts", {}).get("suspicious", [])[:20]
    summary    = findings.get("summary", {})
    browser    = findings.get("artifacts", {}).get("browser_hints", {}).get("artifacts", [])[:5]
    registry   = findings.get("artifacts", {}).get("registry_hints", {}).get("keys_of_interest", [])[:5]
    lolbas     = findings.get("artifacts", {}).get("executables", {}).get("suspicious_cmds", [])[:5]

    prompt = f"""Analyze the following disk image forensic findings and provide an expert assessment.

DISK ANALYSIS SUMMARY:
- Image Format: {summary.get('image_format','unknown')}
- Partition Type: {summary.get('partition_type','unknown')}
- Partition Count: {summary.get('partition_count',0)}
- Total Suspicious Indicators: {summary.get('total_suspicious',0)}
- Browser Artifacts: {summary.get('browser_artifacts',0)}
- Registry Keys of Interest: {summary.get('registry_keys',0)}
- Prefetch Entries: {summary.get('prefetch_entries',0)}
- Event Log Files: {summary.get('event_logs',0)}
- URLs Found: {summary.get('urls_found',0)}
- Credential Hints: {summary.get('credential_hints',0)}

BROWSER ARTIFACTS FOUND:
{json.dumps(browser, indent=2)}

REGISTRY PERSISTENCE KEYS:
{json.dumps(registry, indent=2)}

LOLBAS/SUSPICIOUS COMMANDS:
{json.dumps(lolbas, indent=2)}

TOP SUSPICIOUS INDICATORS:
{json.dumps(suspicious[:10], indent=2)}

Based ONLY on the above artifacts, provide:
1. Executive summary of disk analysis findings (3-5 sentences)
2. Key forensic findings with forensic significance
3. Evidence of malware, unauthorized access, or policy violations (based solely on evidence)
4. 5 specific investigation questions for the examiner
5. Recommended next steps and additional artifacts to examine
"""
    return query_ai(prompt, case_id, examiner, mode, api_key=api_key)


def generate_executive_summary(
    case_id:    str,
    examiner:   str,
    all_findings: dict,
    mode:       str = None,
    api_key:    str = None,
) -> dict:
    """Generate a final executive summary combining all investigation findings."""
    prompt = f"""You are preparing the executive summary section of an official digital forensics report.

CASE OVERVIEW:
{json.dumps({k: v for k, v in all_findings.items() if k not in ['raw_data']}, indent=2, default=str)[:4000]}

Based ONLY on the above forensic findings, write a professional executive summary suitable for
senior management and legal review. Include:
1. Brief incident description (2-3 sentences)
2. Key forensic evidence discovered
3. Severity assessment with justification
4. Impact assessment
5. Immediate recommended actions
6. Legal and compliance considerations

Write in clear, professional language. Avoid technical jargon where possible.
Every claim must be supported by the provided evidence.
"""
    return query_ai(prompt, case_id, examiner, mode, api_key=api_key)


def generate_investigation_questions(
    artifacts: dict,
    case_id:   str = None,
    examiner:  str = None,
    mode:      str = None,
    api_key:   str = None,
) -> dict:
    """Generate targeted investigation questions based on artifacts."""
    prompt = f"""Based on the following forensic artifacts, generate 10 specific, actionable
investigation questions that a forensic examiner should pursue.

ARTIFACTS:
{json.dumps(artifacts, indent=2, default=str)[:3000]}

For each question:
- State the question clearly
- Explain which artifact prompted it
- Suggest what evidence to look for next
- Assign priority: Critical / High / Medium / Low
"""
    return query_ai(prompt, case_id, examiner, mode, api_key=api_key)


# ── AI Status ─────────────────────────────────────────────────────────────────

def get_ai_status() -> dict:
    """Check current AI configuration and availability."""
    status = {
        "mode":           AI_MODE,
        "configured":     AI_MODE != "disabled",
        "backends": {
            "openai": {
                "available":   bool(AI_OPENAI_KEY),
                "key_set":     bool(AI_OPENAI_KEY),
                "default_model": "gpt-4o",
            },
            "anthropic": {
                "available":   bool(AI_ANTHROPIC_KEY),
                "key_set":     bool(AI_ANTHROPIC_KEY),
                "default_model": "claude-sonnet-4-20250514",
            },
            "local": {
                "url":         AI_LOCAL_URL,
                "default_model": "llama3",
                "note":        "Requires Ollama running at the configured URL",
            },
        },
        "disclaimer": (
            "AI analysis summarizes parsed artifacts only. "
            "It never invents evidence. All AI conclusions reference exact artifact sources. "
            "AI output is clearly labeled and must be independently verified by the examiner."
        ),
    }

    # Test local connection if mode is local
    if AI_MODE == "local":
        try:
            import urllib.request
            urllib.request.urlopen(f"{AI_LOCAL_URL}/api/tags", timeout=3)
            status["local_reachable"] = True
        except Exception:
            status["local_reachable"] = False

    return status
