"""
DFIR Toolkit - Evidence Manager
Manages forensic cases, evidence registration, and chain-of-custody tracking.
CRITICAL: Never modifies original evidence. All operations are read-only on source.
"""
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from backend.config import EVIDENCE_DIR, TOOL_VERSION
from backend.core.database import get_db, row_to_dict, rows_to_list
from backend.core.audit_logger import log_action


# ── Case Management ──────────────────────────────────────────────────────────

def create_case(
    name:        str,
    examiner:    str,
    description: str = "",
    case_number: str = "",
    client:      str = "",
) -> dict:
    """
    Create a new forensic case.
    A case folder is created under /evidence/<case_id>/ for all related evidence.
    """
    case_id = str(uuid.uuid4())[:8].upper()
    now     = datetime.now(timezone.utc).isoformat()

    with get_db() as conn:
        conn.execute(
            """INSERT INTO cases (id, name, examiner, description, created_at,
               updated_at, status, case_number, client)
               VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?)""",
            (case_id, name, examiner, description, now, now, case_number, client)
        )

    # Create case folder in evidence directory
    case_dir = EVIDENCE_DIR / case_id
    case_dir.mkdir(parents=True, exist_ok=True)

    log_action("create_case", "evidence_manager", "success",
               case_id=case_id, examiner=examiner,
               details={"name": name, "case_number": case_number})

    return get_case(case_id)


def get_case(case_id: str) -> Optional[dict]:
    """Fetch a case by ID."""
    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM cases WHERE id=?", (case_id,)
        ).fetchone()
    return row_to_dict(row)


def list_cases(status: str = None) -> list[dict]:
    """List all cases, optionally filtered by status."""
    with get_db() as conn:
        if status:
            rows = conn.execute(
                "SELECT * FROM cases WHERE status=? ORDER BY created_at DESC", (status,)
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM cases ORDER BY created_at DESC"
            ).fetchall()
    return rows_to_list(rows)


def update_case(case_id: str, **kwargs) -> Optional[dict]:
    """Update case fields."""
    allowed = {"name", "description", "status", "case_number", "client"}
    updates = {k: v for k, v in kwargs.items() if k in allowed}
    if not updates:
        return get_case(case_id)

    now = datetime.now(timezone.utc).isoformat()
    updates["updated_at"] = now
    set_clause = ", ".join(f"{k}=?" for k in updates)
    values = list(updates.values()) + [case_id]

    with get_db() as conn:
        conn.execute(f"UPDATE cases SET {set_clause} WHERE id=?", values)

    log_action("update_case", "evidence_manager", case_id=case_id, details=updates)
    return get_case(case_id)


def delete_case(case_id: str, examiner: str) -> bool:
    """
    Soft-delete a case (mark as deleted, preserve evidence files).
    Evidence files are NEVER deleted — chain of custody requires preservation.
    """
    with get_db() as conn:
        conn.execute(
            "UPDATE cases SET status='deleted', updated_at=? WHERE id=?",
            (datetime.now(timezone.utc).isoformat(), case_id)
        )
    log_action("delete_case", "evidence_manager", "warning",
               case_id=case_id, examiner=examiner,
               details="Soft delete — evidence files preserved")
    return True


# ── Evidence Items ───────────────────────────────────────────────────────────

def register_evidence(
    case_id:     str,
    name:        str,
    evidence_type: str,
    examiner:    str,
    source_path: str  = "",
    stored_path: str  = "",
    sha256:      str  = "",
    md5:         str  = "",
    size:        int  = 0,
    notes:       str  = "",
    module:      str  = "",
) -> dict:
    """
    Register an evidence item in the case record (chain of custody entry).
    Call this after acquiring or importing any evidence file.
    """
    ev_id = str(uuid.uuid4())
    now   = datetime.now(timezone.utc).isoformat()

    with get_db() as conn:
        conn.execute(
            """INSERT INTO evidence_items
               (id, case_id, name, type, source_path, stored_path,
                sha256, md5, size, acquired_at, examiner, notes, module)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (ev_id, case_id, name, evidence_type, source_path, stored_path,
             sha256, md5, size, now, examiner, notes, module)
        )

    log_action("register_evidence", "evidence_manager", "success",
               case_id=case_id, examiner=examiner,
               details={"name": name, "type": evidence_type, "sha256": sha256},
               input_path=source_path, output_path=stored_path)

    return get_evidence_item(ev_id)


def get_evidence_item(evidence_id: str) -> Optional[dict]:
    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM evidence_items WHERE id=?", (evidence_id,)
        ).fetchone()
    return row_to_dict(row)


def list_evidence(case_id: str) -> list[dict]:
    """List all evidence items for a case."""
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM evidence_items WHERE case_id=? ORDER BY acquired_at DESC",
            (case_id,)
        ).fetchall()
    return rows_to_list(rows)


def get_case_folder(case_id: str) -> Path:
    """Get (and ensure exists) the evidence folder for a case."""
    folder = EVIDENCE_DIR / case_id
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def get_case_stats(case_id: str) -> dict:
    """Return statistics for a case."""
    with get_db() as conn:
        evidence_count = conn.execute(
            "SELECT COUNT(*) FROM evidence_items WHERE case_id=?", (case_id,)
        ).fetchone()[0]
        log_count = conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE case_id=?", (case_id,)
        ).fetchone()[0]
        total_size = conn.execute(
            "SELECT COALESCE(SUM(size), 0) FROM evidence_items WHERE case_id=?", (case_id,)
        ).fetchone()[0]
    return {
        "evidence_count": evidence_count,
        "log_count":      log_count,
        "total_size":     total_size,
    }
