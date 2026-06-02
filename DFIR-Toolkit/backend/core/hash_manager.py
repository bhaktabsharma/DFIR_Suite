"""
DFIR Toolkit - Hash Manager
Computes and verifies SHA256 and MD5 hashes for evidence integrity.
Every evidence file MUST be hashed before and after storage.
"""
import hashlib
import os
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional

from backend.config import HASH_CHUNK_SIZE
from backend.core.database import get_db


class HashResult:
    """Holds hash computation results."""
    def __init__(self, sha256: str, md5: str, size: int, file_path: str):
        self.sha256    = sha256
        self.md5       = md5
        self.size      = size
        self.file_path = file_path
        self.computed_at = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> dict:
        return {
            "sha256":      self.sha256,
            "md5":         self.md5,
            "size":        self.size,
            "size_human":  _human_size(self.size),
            "file_path":   self.file_path,
            "computed_at": self.computed_at,
        }


def hash_file(file_path: str | Path, case_id: Optional[str] = None, note: str = "") -> HashResult:
    file_path = Path(file_path)
    if not file_path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")
    if not file_path.is_file():
        raise ValueError(f"Path is not a file: {file_path}")

    sha256_hasher = hashlib.sha256()
    md5_hasher    = hashlib.md5()
    total_bytes   = 0

    with open(file_path, "rb") as f:
        while chunk := f.read(HASH_CHUNK_SIZE):
            sha256_hasher.update(chunk)
            md5_hasher.update(chunk)
            total_bytes += len(chunk)

    result = HashResult(
        sha256    = sha256_hasher.hexdigest(),
        md5       = md5_hasher.hexdigest(),
        size      = total_bytes,
        file_path = str(file_path),
    )

    # Save to registry
    _save_to_registry(result, case_id, note)
    return result


def hash_bytes(data: bytes) -> dict:
    """Hash raw bytes (e.g., for small in-memory content)."""
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "md5":    hashlib.md5(data).hexdigest(),
        "size":   len(data),
    }


def verify_file(file_path: str | Path, expected_sha256: str) -> dict:
    """
    Re-hash a file and compare against expected hash.
    Returns verification result with match status.
    Critical for evidence integrity checks.
    """
    result = hash_file(file_path, note="integrity_check")
    match  = result.sha256.lower() == expected_sha256.lower()
    return {
        "verified":        match,
        "file_path":       str(file_path),
        "expected_sha256": expected_sha256,
        "actual_sha256":   result.sha256,
        "md5":             result.md5,
        "size":            result.size,
        "checked_at":      result.computed_at,
        "status":          "PASS — Hashes match" if match else "FAIL — Hash mismatch detected!",
    }


def get_hash_history(file_path: str, case_id: Optional[str] = None) -> list:
    """Retrieve all recorded hashes for a given file path."""
    with get_db() as conn:
        if case_id:
            rows = conn.execute(
                "SELECT * FROM hash_registry WHERE file_path=? AND case_id=? ORDER BY hashed_at DESC",
                (str(file_path), case_id)
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM hash_registry WHERE file_path=? ORDER BY hashed_at DESC",
                (str(file_path),)
            ).fetchall()
    return [dict(r) for r in rows]


def _save_to_registry(result: HashResult, case_id: Optional[str], note: str):
    """Persist hash result to database."""
    with get_db() as conn:
        conn.execute(
            """INSERT INTO hash_registry (file_path, sha256, md5, size, hashed_at, case_id, note)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (result.file_path, result.sha256, result.md5,
             result.size, result.computed_at, case_id, note)
        )


def _human_size(size: int) -> str:
    """Convert bytes to human-readable string."""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} PB"
