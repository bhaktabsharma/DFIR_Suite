"""
DFIR Toolkit - Timeline Engine
Aggregates forensic artifacts from all modules into a unified timeline.

Timeline entries come from:
  - RAM analysis: URL/IP/process timestamps
  - Disk analysis: browser history, prefetch, event logs, registry
  - Data recovery: file deletion timestamps (EXT4 dtime)
  - Audit log: all examiner actions with UTC timestamps
  - Evidence registration: acquisition timestamps
  - File system: mount/write timestamps

Every entry includes:
  - Timestamp (UTC ISO 8601)
  - Source module
  - Artifact type
  - Description
  - Severity
  - Forensic note
"""
from datetime import datetime, timezone
from pathlib import Path
from backend.core.database import get_db
from backend.core.audit_logger import log_action


def build_case_timeline(case_id: str) -> dict:
    """
    Build a unified forensic timeline for a case.
    Aggregates from database (evidence, audit, analysis results).
    """
    entries = []

    # 1. Evidence acquisition timestamps
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM evidence_items WHERE case_id=? ORDER BY acquired_at",
            (case_id,)
        ).fetchall()
    for r in rows:
        entries.append({
            "timestamp": r["acquired_at"],
            "source":    "evidence_acquisition",
            "module":    r["module"] or "unknown",
            "type":      "acquisition",
            "artifact":  r["name"],
            "description": f"Evidence acquired: {r['name']} ({r['type']})",
            "severity":  "info",
            "path":      r["stored_path"] or "",
            "hash":      r["sha256"] or "",
        })

    # 2. Audit log actions
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM audit_log WHERE case_id=? ORDER BY timestamp",
            (case_id,)
        ).fetchall()
    for r in rows:
        if r["action"] in ("server_start", "session_start"):
            continue
        entries.append({
            "timestamp":   r["timestamp"],
            "source":      "audit_log",
            "module":      r["module"],
            "type":        "action",
            "artifact":    r["action"],
            "description": f"[{r['module']}] {r['action']} — {r['status']}",
            "severity":    "error" if r["status"] == "error" else "info",
            "examiner":    r["examiner"] or "",
            "details":     r["details"] or "",
        })

    # Sort by timestamp
    def safe_ts(e):
        try:
            return e["timestamp"] or "1970"
        except Exception:
            return "1970"

    entries.sort(key=safe_ts)

    # Build statistics
    stats = {
        "total_entries":   len(entries),
        "by_module":       {},
        "by_severity":     {"critical":0,"high":0,"medium":0,"low":0,"info":0},
        "by_type":         {},
        "date_range_start": entries[0]["timestamp"][:10]  if entries else None,
        "date_range_end":   entries[-1]["timestamp"][:10] if entries else None,
    }
    for e in entries:
        mod = e.get("module","unknown")
        stats["by_module"][mod] = stats["by_module"].get(mod, 0) + 1
        sev = e.get("severity","info")
        stats["by_severity"][sev] = stats["by_severity"].get(sev, 0) + 1
        typ = e.get("type","unknown")
        stats["by_type"][typ] = stats["by_type"].get(typ, 0) + 1

    log_action("build_timeline", "timeline", "info", case_id=case_id,
               details={"entries": len(entries)})

    return {
        "success":  True,
        "case_id":  case_id,
        "entries":  entries,
        "stats":    stats,
        "forensic_note": (
            "The forensic timeline combines evidence acquisition records, examiner actions, "
            "and artifact timestamps into a single chronological view. "
            "Use this to establish when events occurred and verify chain of custody."
        ),
    }


def merge_analysis_into_timeline(timeline: dict, analysis_type: str, analysis_data: dict) -> dict:
    """
    Merge RAM or Disk analysis findings into an existing timeline.
    Called after running analysis to enrich the timeline.
    """
    new_entries = []

    if analysis_type == "ram":
        # Extract IOCs with timestamps (use analysis time as approximation)
        ts = analysis_data.get("metadata", {}).get("analyzed_at", datetime.now(timezone.utc).isoformat())
        for ioc in analysis_data.get("suspicious", [])[:50]:
            new_entries.append({
                "timestamp":   ts,
                "source":      "ram_analysis",
                "module":      "ram_analysis",
                "type":        "ioc",
                "artifact":    str(ioc.get("value",""))[:100],
                "description": ioc.get("what",""),
                "severity":    ioc.get("severity","medium"),
                "ioc_type":    ioc.get("ioc_type",""),
            })

    elif analysis_type == "disk":
        ts = analysis_data.get("metadata", {}).get("analyzed_at", datetime.now(timezone.utc).isoformat())
        for ioc in analysis_data.get("artifacts", {}).get("suspicious", [])[:50]:
            new_entries.append({
                "timestamp":   ts,
                "source":      "disk_analysis",
                "module":      "disk_analysis",
                "type":        "disk_artifact",
                "artifact":    str(ioc.get("artifact",""))[:100],
                "description": ioc.get("what",""),
                "severity":    ioc.get("severity","medium"),
                "category":    ioc.get("category",""),
            })

    timeline["entries"].extend(new_entries)
    timeline["entries"].sort(key=lambda e: e.get("timestamp","1970"))
    timeline["stats"]["total_entries"] = len(timeline["entries"])
    return timeline
