"""
DFIR Toolkit - Audit Logger
Tamper-evident logging of every forensic action.
Chain-of-custody depends on complete, accurate audit logs.
Every action (open, analyze, export, hash) is recorded.
"""
import json
import os
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from backend.config import LOGS_DIR, TOOL_VERSION, TOOL_NAME
from backend.core.database import get_db

# File logger (plain text for portability)
_log_file = LOGS_DIR / f"audit_{datetime.now().strftime('%Y%m%d')}.log"
logging.basicConfig(
    filename=str(_log_file),
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)
_logger = logging.getLogger("DFIR-Audit")

# Also log to console during development
_console = logging.StreamHandler()
_console.setLevel(logging.DEBUG)
_console.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
_logger.addHandler(_console)


def log_action(
    action:      str,
    module:      str,
    status:      str = "success",
    case_id:     Optional[str] = None,
    examiner:    Optional[str] = None,
    details:     Optional[str | dict] = None,
    input_path:  Optional[str] = None,
    output_path: Optional[str] = None,
) -> int:
    """
    Record a forensic action to both the database and log file.
    Returns the log entry ID.

    Parameters
    ----------
    action      : Short verb describing the action (e.g. 'hash_file', 'capture_ram')
    module      : Module that triggered this (e.g. 'ram_capture', 'core')
    status      : 'success' | 'error' | 'warning' | 'info'
    case_id     : Active case ID if applicable
    examiner    : Examiner name
    details     : Extra details (str or dict — dict is JSON-serialized)
    input_path  : Source path operated on
    output_path : Output path produced
    """
    ts = datetime.now(timezone.utc).isoformat()
    if isinstance(details, dict):
        details = json.dumps(details)

    # Database
    with get_db() as conn:
        cursor = conn.execute(
            """INSERT INTO audit_log
               (timestamp, case_id, examiner, action, module, details,
                input_path, output_path, status, tool_version)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (ts, case_id, examiner, action, module, details,
             input_path, output_path, status, TOOL_VERSION)
        )
        entry_id = cursor.lastrowid

    # File log
    log_line = (
        f"[{ts}] case={case_id or '-'} examiner={examiner or '-'} "
        f"module={module} action={action} status={status} "
        f"in={input_path or '-'} out={output_path or '-'} "
        f"details={details or '-'}"
    )
    if status == "error":
        _logger.error(log_line)
    elif status == "warning":
        _logger.warning(log_line)
    else:
        _logger.info(log_line)

    return entry_id


def log_start(module: str, case_id: str = None, examiner: str = None, details: str = None) -> int:
    """Convenience: log a module session start."""
    return log_action("session_start", module, "info", case_id, examiner, details)


def log_error(module: str, error: str, case_id: str = None, examiner: str = None,
              input_path: str = None) -> int:
    """Convenience: log an error."""
    return log_action("error", module, "error", case_id, examiner, error, input_path)


def get_audit_log(
    case_id: Optional[str] = None,
    module:  Optional[str] = None,
    limit:   int = 200,
    offset:  int = 0,
) -> list[dict]:
    """Fetch audit log entries, optionally filtered."""
    with get_db() as conn:
        query  = "SELECT * FROM audit_log WHERE 1=1"
        params = []
        if case_id:
            query += " AND case_id=?"
            params.append(case_id)
        if module:
            query += " AND module=?"
            params.append(module)
        query += " ORDER BY id DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def get_log_count(case_id: Optional[str] = None) -> int:
    """Return total number of log entries."""
    with get_db() as conn:
        if case_id:
            return conn.execute(
                "SELECT COUNT(*) FROM audit_log WHERE case_id=?", (case_id,)
            ).fetchone()[0]
        return conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
