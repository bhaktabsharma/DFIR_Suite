"""
DFIR Toolkit - Database Layer
SQLite database for cases, evidence items, and audit logs.
"""
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from backend.config import DB_PATH


@contextmanager
def get_db():
    """Context manager for database connections."""
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    """Create all tables if they don't exist."""
    with get_db() as conn:
        conn.executescript("""
        -- ── Cases ──────────────────────────────────────────────────────────
        CREATE TABLE IF NOT EXISTS cases (
            id           TEXT PRIMARY KEY,
            name         TEXT NOT NULL,
            examiner     TEXT NOT NULL,
            description  TEXT,
            created_at   TEXT NOT NULL,
            updated_at   TEXT NOT NULL,
            status       TEXT DEFAULT 'active',
            case_number  TEXT,
            client       TEXT
        );

        -- ── Evidence Items ──────────────────────────────────────────────────
        CREATE TABLE IF NOT EXISTS evidence_items (
            id           TEXT PRIMARY KEY,
            case_id      TEXT NOT NULL,
            name         TEXT NOT NULL,
            type         TEXT NOT NULL,
            source_path  TEXT,
            stored_path  TEXT,
            sha256       TEXT,
            md5          TEXT,
            size         INTEGER,
            acquired_at  TEXT NOT NULL,
            examiner     TEXT NOT NULL,
            notes        TEXT,
            module       TEXT,
            FOREIGN KEY (case_id) REFERENCES cases(id)
        );

        -- ── Audit Log ───────────────────────────────────────────────────────
        CREATE TABLE IF NOT EXISTS audit_log (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp    TEXT NOT NULL,
            case_id      TEXT,
            examiner     TEXT,
            action       TEXT NOT NULL,
            module       TEXT NOT NULL,
            details      TEXT,
            input_path   TEXT,
            output_path  TEXT,
            status       TEXT NOT NULL,
            tool_version TEXT NOT NULL,
            ip_address   TEXT
        );

        -- ── Settings ────────────────────────────────────────────────────────
        CREATE TABLE IF NOT EXISTS settings (
            key          TEXT PRIMARY KEY,
            value        TEXT NOT NULL,
            updated_at   TEXT NOT NULL
        );

        -- ── Hash Registry ───────────────────────────────────────────────────
        CREATE TABLE IF NOT EXISTS hash_registry (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            file_path    TEXT NOT NULL,
            sha256       TEXT NOT NULL,
            md5          TEXT NOT NULL,
            size         INTEGER,
            hashed_at    TEXT NOT NULL,
            case_id      TEXT,
            note         TEXT
        );
        """)
    print("[DB] Database initialized successfully.")


def row_to_dict(row):
    """Convert sqlite3.Row to plain dict."""
    if row is None:
        return None
    return dict(row)


def rows_to_list(rows):
    """Convert list of sqlite3.Row to list of dicts."""
    return [dict(r) for r in rows]
