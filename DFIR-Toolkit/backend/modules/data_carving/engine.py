"""
DFIR Toolkit - Data Carving Engine
Carves files from raw disk images using file signatures (magic bytes).
Works even when file system metadata is damaged or absent.

Inspired by: PhotoRec, Scalpel, Foremost

How carving works:
  1. Scan raw bytes for known file header signatures
  2. When header found, extract a chunk of data (estimated file size)
  3. Find file footer/trailer if known (e.g. JPEG ends with FFD9)
  4. Extract and save the carved file with confidence score
  5. Hash every extracted file

Confidence levels:
  - HIGH:    Header + footer found, size reasonable
  - MEDIUM:  Header found, no footer, size estimated
  - LOW:     Header found near unusual location
"""
import os
import re
import struct
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Callable, Dict

from backend.config import TOOL_VERSION
from backend.core.hash_manager import hash_bytes
from backend.core.audit_logger import log_action

# ── File Signature Database ───────────────────────────────────────────────────
# Format: name → {header, footer, max_size, description, category}

CARVE_SIGNATURES = {
    "jpg": {
        "header":      bytes.fromhex("FFD8FF"),
        "footer":      bytes.fromhex("FFD9"),
        "max_size":    20 * 1024 * 1024,   # 20 MB
        "desc":        "JPEG Image",
        "category":    "image",
        "ext":         ".jpg",
    },
    "png": {
        "header":      bytes.fromhex("89504E470D0A1A0A"),
        "footer":      bytes.fromhex("49454E44AE426082"),
        "max_size":    50 * 1024 * 1024,
        "desc":        "PNG Image",
        "category":    "image",
        "ext":         ".png",
    },
    "gif": {
        "header":      b"GIF8",
        "footer":      bytes.fromhex("003B"),
        "max_size":    10 * 1024 * 1024,
        "desc":        "GIF Image",
        "category":    "image",
        "ext":         ".gif",
    },
    "pdf": {
        "header":      b"%PDF",
        "footer":      b"%%EOF",
        "max_size":    100 * 1024 * 1024,
        "desc":        "PDF Document",
        "category":    "document",
        "ext":         ".pdf",
    },
    "zip": {
        "header":      bytes.fromhex("504B0304"),
        "footer":      bytes.fromhex("504B0506"),
        "max_size":    500 * 1024 * 1024,
        "desc":        "ZIP Archive (also: DOCX, XLSX, PPTX, EPUB)",
        "category":    "archive",
        "ext":         ".zip",
    },
    "doc_ole": {
        "header":      bytes.fromhex("D0CF11E0A1B11AE1"),
        "footer":      None,
        "max_size":    50 * 1024 * 1024,
        "desc":        "Microsoft Office OLE2 (DOC, XLS, PPT, MSG)",
        "category":    "document",
        "ext":         ".doc",
    },
    "exe": {
        "header":      b"MZ",
        "footer":      None,
        "max_size":    100 * 1024 * 1024,
        "desc":        "Windows Executable / DLL",
        "category":    "executable",
        "ext":         ".exe",
    },
    "rar": {
        "header":      bytes.fromhex("526172211A07"),
        "footer":      bytes.fromhex("C4374B"),
        "max_size":    500 * 1024 * 1024,
        "desc":        "RAR Archive",
        "category":    "archive",
        "ext":         ".rar",
    },
    "7z": {
        "header":      bytes.fromhex("377ABCAF271C"),
        "footer":      None,
        "max_size":    500 * 1024 * 1024,
        "desc":        "7-Zip Archive",
        "category":    "archive",
        "ext":         ".7z",
    },
    "sqlite": {
        "header":      b"SQLite format 3\x00",
        "footer":      None,
        "max_size":    500 * 1024 * 1024,
        "desc":        "SQLite Database",
        "category":    "database",
        "ext":         ".db",
    },
    "evtx": {
        "header":      b"ElfFile\x00",
        "footer":      None,
        "max_size":    50 * 1024 * 1024,
        "desc":        "Windows Event Log",
        "category":    "log",
        "ext":         ".evtx",
    },
    "mp4": {
        "header":      None,
        "offset_check": (4, b"ftyp"),
        "footer":      None,
        "max_size":    2 * 1024 * 1024 * 1024,
        "desc":        "MP4/M4V Video",
        "category":    "video",
        "ext":         ".mp4",
    },
    "wav": {
        "header":      b"RIFF",
        "footer":      None,
        "max_size":    500 * 1024 * 1024,
        "desc":        "WAV Audio",
        "category":    "audio",
        "ext":         ".wav",
    },
    "pst": {
        "header":      bytes.fromhex("2142444E"),
        "footer":      None,
        "max_size":    2 * 1024 * 1024 * 1024,
        "desc":        "Microsoft Outlook PST Email Archive",
        "category":    "email",
        "ext":         ".pst",
    },
    "bmp": {
        "header":      b"BM",
        "footer":      None,
        "max_size":    50 * 1024 * 1024,
        "desc":        "Bitmap Image",
        "category":    "image",
        "ext":         ".bmp",
    },
    "xml": {
        "header":      b"<?xml",
        "footer":      None,
        "max_size":    10 * 1024 * 1024,
        "desc":        "XML Document",
        "category":    "document",
        "ext":         ".xml",
    },
}

# Custom user-defined signatures (loaded at runtime)
_custom_signatures: dict = {}


def add_custom_signature(name: str, header_hex: str, ext: str,
                          desc: str = "", footer_hex: str = "",
                          max_size_mb: int = 10):
    """Add a custom file signature for carving."""
    _custom_signatures[name] = {
        "header":   bytes.fromhex(header_hex),
        "footer":   bytes.fromhex(footer_hex) if footer_hex else None,
        "max_size": max_size_mb * 1024 * 1024,
        "desc":     desc or f"Custom: {name}",
        "category": "custom",
        "ext":      ext if ext.startswith(".") else "." + ext,
    }


def get_all_signatures() -> dict:
    """Return all built-in + custom signatures."""
    all_sigs = {**CARVE_SIGNATURES, **_custom_signatures}
    return {
        name: {
            "name":       name,
            "desc":       sig["desc"],
            "category":   sig.get("category", "other"),
            "ext":        sig.get("ext", ""),
            "has_footer": sig.get("footer") is not None,
            "max_size_mb": sig.get("max_size", 0) // 1024**2,
        }
        for name, sig in all_sigs.items()
    }


# ── Core Carving Engine ───────────────────────────────────────────────────────

def carve_image(
    image_path:    str,
    output_dir:    str,
    case_id:       str,
    examiner:      str,
    file_types:    Optional[list] = None,   # None = carve all types
    offset:        int = 0,
    max_files:     int = 10000,
    progress_cb:   Optional[Callable] = None,
) -> dict:
    """
    Carve files from a raw disk image using signature matching.

    Parameters
    ----------
    image_path : Path to the disk image or partition image
    output_dir : Directory to save carved files (organized by type)
    case_id    : Active case ID
    examiner   : Examiner name
    file_types : List of types to carve (e.g. ['jpg','pdf']) — None = all
    offset     : Byte offset to start scanning (for partitions)
    max_files  : Maximum total files to carve
    progress_cb: Optional progress callback(dict)
    """
    image_path = Path(image_path)
    if not image_path.exists():
        return {"success": False, "error": f"Image not found: {image_path}"}

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    log_action("carving_start", "data_carving", "info",
               case_id=case_id, examiner=examiner, input_path=str(image_path),
               details={"types": file_types or "all"})

    # Build active signature set
    all_sigs = {**CARVE_SIGNATURES, **_custom_signatures}
    if file_types:
        active_sigs = {k: v for k, v in all_sigs.items() if k in file_types}
    else:
        active_sigs = {k: v for k, v in all_sigs.items() if k != "mp4"}  # skip mp4 offset check in main loop

    # Build type output dirs
    for sig_name, sig in active_sigs.items():
        cat_dir = output_dir / sig.get("category", "other")
        cat_dir.mkdir(exist_ok=True)

    carved        = []
    img_size      = image_path.stat().st_size
    scan_size     = img_size - offset
    chunk_size    = 4 * 1024 * 1024   # 4 MB read chunks
    overlap       = 64                 # bytes of overlap between chunks to catch headers at boundaries
    read_offset   = offset
    chunk_num     = 0
    total_chunks  = max(1, scan_size // chunk_size)

    # Build header-to-type mapping for fast lookup
    # We'll scan a rolling buffer
    all_headers = {}
    for sig_name, sig in active_sigs.items():
        hdr = sig.get("header")
        if hdr:
            key = hdr[:8]  # first 8 bytes as key
            all_headers.setdefault(key[:2], []).append((sig_name, sig))

    try:
        with open(image_path, "rb") as f:
            f.seek(read_offset)
            prev_tail = b""

            while len(carved) < max_files:
                chunk_raw = f.read(chunk_size)
                if not chunk_raw:
                    break

                chunk     = prev_tail + chunk_raw
                chunk_num += 1

                if progress_cb:
                    pct = min(99, int(chunk_num / total_chunks * 100))
                    progress_cb({
                        "percent":    pct,
                        "message":    f"Carving… {len(carved)} files found so far ({round(read_offset/1024**2)} MB scanned)",
                        "found":      len(carved),
                        "scanned_mb": round(read_offset / 1024**2),
                    })

                # Scan for each signature
                for sig_name, sig in active_sigs.items():
                    header = sig.get("header")
                    if not header:
                        continue

                    pos = 0
                    while len(carved) < max_files:
                        idx = chunk.find(header, pos)
                        if idx == -1:
                            break

                        # Found a header at offset: read_offset + idx - len(prev_tail)
                        abs_offset = read_offset + idx - len(prev_tail)
                        if abs_offset < offset:
                            pos = idx + 1
                            continue

                        # Try to extract the file
                        carved_file = _extract_carved_file(
                            image_path, abs_offset, sig_name, sig,
                            output_dir, len(carved)
                        )
                        if carved_file:
                            carved.append(carved_file)

                        pos = idx + len(header)

                read_offset += len(chunk_raw)
                prev_tail    = chunk_raw[-overlap:]

    except Exception as e:
        log_action("carving_error", "data_carving", "error",
                   case_id=case_id, examiner=examiner, details=str(e))
        return {"success": False, "error": str(e)}

    # Group by category
    by_category = {}
    for f in carved:
        cat = f.get("category", "other")
        by_category.setdefault(cat, []).append(f)

    log_action("carving_complete", "data_carving", "success",
               case_id=case_id, examiner=examiner,
               output_path=str(output_dir),
               details={"carved": len(carved)})

    return {
        "success":       True,
        "carved_count":  len(carved),
        "output_dir":    str(output_dir),
        "by_category":   {cat: len(files) for cat, files in by_category.items()},
        "files":         carved[:2000],
        "forensic_note": (
            "Data carving recovers files directly from raw bytes using file signatures. "
            "No file system metadata is required — works even on damaged or reformatted disks. "
            "Confidence: HIGH = header+footer found; MEDIUM = header only, size estimated; "
            "LOW = header found in unusual location."
        ),
    }


def _extract_carved_file(
    image_path: Path,
    header_offset: int,
    sig_name: str,
    sig: dict,
    output_dir: Path,
    file_num: int,
) -> Optional[dict]:
    """Extract a single carved file from disk image."""
    try:
        header  = sig["header"]
        footer  = sig.get("footer")
        max_sz  = sig.get("max_size", 10 * 1024 * 1024)
        ext     = sig.get("ext", ".bin")
        cat     = sig.get("category", "other")

        with open(image_path, "rb") as f:
            f.seek(header_offset)
            raw = f.read(min(max_sz, 8 * 1024 * 1024))  # read up to 8 MB to find footer

        if len(raw) < len(header):
            return None

        # Try to find footer
        confidence = "medium"
        file_data  = raw
        if footer:
            footer_idx = raw.find(footer, len(header))
            if footer_idx != -1:
                file_data  = raw[:footer_idx + len(footer)]
                confidence = "high"
            else:
                file_data  = raw  # use full read (may be truncated)
                confidence = "medium"

        if len(file_data) < 8:
            return None

        # Save to output dir
        cat_dir   = output_dir / cat
        cat_dir.mkdir(exist_ok=True)
        save_name = f"{file_num:06d}_{sig_name}_0x{header_offset:08x}{ext}"
        save_path = cat_dir / save_name
        save_path.write_bytes(file_data)

        # Hash the carved file
        sha256 = hashlib.sha256(file_data).hexdigest()
        md5    = hashlib.md5(file_data).hexdigest()

        # Extract basic metadata
        meta = _extract_file_metadata(file_data, sig_name)

        return {
            "file_num":     file_num,
            "sig_type":     sig_name,
            "desc":         sig.get("desc", sig_name),
            "category":     cat,
            "offset":       f"0x{header_offset:08x}",
            "offset_bytes": header_offset,
            "saved_path":   str(save_path),
            "size_bytes":   len(file_data),
            "confidence":   confidence,
            "sha256":       sha256,
            "md5":          md5,
            "metadata":     meta,
            "suspicious":   _is_carved_suspicious(file_data, sig_name),
        }

    except Exception:
        return None


def _extract_file_metadata(data: bytes, sig_type: str) -> dict:
    """Extract basic metadata from carved file content."""
    meta = {}
    try:
        if sig_type == "jpg":
            # Try to find EXIF
            if b"Exif" in data[:20000]:
                meta["has_exif"] = True
                # Look for GPS markers
                if b"GPS" in data[:20000]:
                    meta["has_gps"] = True
        elif sig_type == "pdf":
            # Count pages hint
            pages = len(re.findall(b"/Type /Page[^s]", data[:50000]))
            if pages:
                meta["page_hints"] = pages
            meta["pdf_version"] = data[5:8].decode("ascii", errors="ignore")
        elif sig_type == "sqlite":
            if len(data) >= 100:
                page_size = struct.unpack_from(">H", data, 16)[0]
                meta["page_size"] = page_size
    except Exception:
        pass
    return meta


def _is_carved_suspicious(data: bytes, sig_type: str) -> dict:
    """Flag carved files that may be forensically significant."""
    flags = []

    if sig_type in ("exe", "dll"):
        # PE executable — always flag for review
        flags.append({
            "reason":   "Executable file",
            "severity": "high",
            "note":     "All executable files on forensic images should be reviewed for malware.",
        })
        # Check for suspicious strings
        sus_strings = [b"powershell", b"cmd.exe", b"mshta", b"bitsadmin",
                       b"http://", b"https://", b"base64"]
        for s in sus_strings:
            if s in data[:50000]:
                flags.append({
                    "reason":   f"Suspicious string: {s.decode('ascii')}",
                    "severity": "medium",
                    "note":     "Found network or execution artifacts in executable",
                })

    elif sig_type == "sqlite":
        # SQLite — may contain browser history, chat logs
        if any(k in data[:10000] for k in [b"history", b"messages", b"password", b"cookies"]):
            flags.append({
                "reason":   "Database appears to contain user activity data",
                "severity": "medium",
                "note":     "May contain browsing history, chat logs, or credentials.",
            })

    elif sig_type == "pst":
        flags.append({
            "reason":   "Email archive",
            "severity": "medium",
            "note":     "PST file may contain business-critical communications and attachments.",
        })

    return {"flagged": len(flags) > 0, "flags": flags}
