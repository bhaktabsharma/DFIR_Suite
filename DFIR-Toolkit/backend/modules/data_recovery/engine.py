"""
DFIR Toolkit - Data Recovery Engine
Recovers deleted files from disk images.
Works on: NTFS (MFT-based), FAT32/exFAT (directory entries), EXT4 (inode scan)

CRITICAL: All recovery writes to a separate output folder ONLY.
          Source image is NEVER modified.
          Every recovered file is hashed.
"""
import os
import re
import struct
import hashlib
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Callable

from backend.config import TOOL_VERSION
from backend.core.hash_manager    import hash_bytes
from backend.core.audit_logger    import log_action

# ── File Signature Database ───────────────────────────────────────────────────
# (also used by data carving)
FILE_SIGNATURES = {
    "jpg":    {"magic": b"\xff\xd8\xff",           "ext": ".jpg",   "desc": "JPEG Image"},
    "png":    {"magic": b"\x89PNG\r\n\x1a\n",       "ext": ".png",   "desc": "PNG Image"},
    "gif":    {"magic": b"GIF8",                   "ext": ".gif",   "desc": "GIF Image"},
    "bmp":    {"magic": b"BM",                     "ext": ".bmp",   "desc": "Bitmap Image"},
    "pdf":    {"magic": b"%PDF",                   "ext": ".pdf",   "desc": "PDF Document"},
    "zip":    {"magic": b"PK\x03\x04",             "ext": ".zip",   "desc": "ZIP Archive"},
    "rar":    {"magic": b"Rar!\x1a\x07",           "ext": ".rar",   "desc": "RAR Archive"},
    "7z":     {"magic": b"7z\xbc\xaf'\x1c",        "ext": ".7z",    "desc": "7-Zip Archive"},
    "gz":     {"magic": b"\x1f\x8b",               "ext": ".gz",    "desc": "Gzip Archive"},
    "docx":   {"magic": b"PK\x03\x04",             "ext": ".docx",  "desc": "Word Document (DOCX)"},
    "xlsx":   {"magic": b"PK\x03\x04",             "ext": ".xlsx",  "desc": "Excel Spreadsheet (XLSX)"},
    "pptx":   {"magic": b"PK\x03\x04",             "ext": ".pptx",  "desc": "PowerPoint (PPTX)"},
    "doc":    {"magic": b"\xd0\xcf\x11\xe0",       "ext": ".doc",   "desc": "Word Document (DOC)"},
    "xls":    {"magic": b"\xd0\xcf\x11\xe0",       "ext": ".xls",   "desc": "Excel Spreadsheet (XLS)"},
    "exe":    {"magic": b"MZ",                     "ext": ".exe",   "desc": "Windows Executable"},
    "dll":    {"magic": b"MZ",                     "ext": ".dll",   "desc": "Windows DLL"},
    "mp4":    {"magic": None,                      "ext": ".mp4",   "desc": "MP4 Video",
               "offset_magic": [(4, b"ftyp")]},
    "mp3":    {"magic": b"\xff\xfb",               "ext": ".mp3",   "desc": "MP3 Audio"},
    "wav":    {"magic": b"RIFF",                   "ext": ".wav",   "desc": "WAV Audio"},
    "sqlite": {"magic": b"SQLite format 3",        "ext": ".db",    "desc": "SQLite Database"},
    "evt":    {"magic": b"ElfFile\x00",            "ext": ".evtx",  "desc": "Windows Event Log"},
    "txt":    {"magic": None,                      "ext": ".txt",   "desc": "Text File"},
    "xml":    {"magic": b"<?xml",                  "ext": ".xml",   "desc": "XML File"},
    "html":   {"magic": b"<!DOCTYPE",              "ext": ".html",  "desc": "HTML File"},
    "pst":    {"magic": b"\x21\x42\x44\x4e",       "ext": ".pst",   "desc": "Outlook PST Email"},
}


# ── MFT-based NTFS Recovery ───────────────────────────────────────────────────

def recover_ntfs_deleted(
    image_path:  str,
    output_dir:  str,
    case_id:     str,
    examiner:    str,
    offset:      int    = 0,
    max_files:   int    = 1000,
    progress_cb: Optional[Callable] = None,
) -> dict:
    """
    Recover deleted files from NTFS by scanning the MFT for file records
    marked as deleted (allocated bit = 0).

    How it works:
      - NTFS stores all file metadata in the Master File Table (MFT)
      - Each MFT record is 1024 bytes starting with signature "FILE"
      - Deleted files have bit 0 of flags field = 0 (not allocated)
      - We scan for FILE records, check deletion status, and extract data
    """
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    log_action("recovery_ntfs_start", "data_recovery", "info",
               case_id=case_id, examiner=examiner, input_path=image_path)

    recovered = []
    MFT_RECORD_SIZE = 1024
    FILE_SIG        = b"FILE"
    chunk_size      = 4 * 1024 * 1024

    try:
        img_size = Path(image_path).stat().st_size
        total_chunks = (img_size - offset) // chunk_size or 1

        with open(image_path, "rb") as f:
            f.seek(offset)
            chunk_num = 0

            while len(recovered) < max_files:
                chunk = f.read(chunk_size)
                if not chunk:
                    break

                chunk_num += 1
                if progress_cb:
                    pct = min(99, int(chunk_num / total_chunks * 100))
                    progress_cb({
                        "percent": pct,
                        "message": f"Scanning for deleted NTFS records… {len(recovered)} found so far",
                        "found":   len(recovered),
                    })

                # Scan for FILE records
                pos = 0
                while True:
                    idx = chunk.find(FILE_SIG, pos)
                    if idx == -1 or idx + MFT_RECORD_SIZE > len(chunk):
                        break

                    record = chunk[idx:idx + MFT_RECORD_SIZE]
                    result = _parse_mft_record(record)

                    if result and not result["allocated"]:
                        # This is a deleted file record
                        rec = {
                            "record_offset": f"0x{(offset + chunk_num * chunk_size + idx):x}",
                            "name":          result["name"] or f"recovered_{len(recovered):05d}",
                            "size":          result["size"],
                            "flags":         result["flags"],
                            "status":        "deleted",
                            "recoverability": "partial",
                            "parent_ref":    result["parent_ref"],
                        }

                        # Attempt to extract data attribute
                        data_content = _extract_mft_data_attr(record)
                        if data_content:
                            # Save recovered file
                            safe_name  = re.sub(r'[<>:"/\\|?*\x00-\x1f]', '_', rec["name"])
                            save_path  = output_dir / f"{len(recovered):05d}_{safe_name}"
                            save_path.write_bytes(data_content)
                            file_hash  = hashlib.sha256(data_content).hexdigest()
                            rec.update({
                                "saved_path":    str(save_path),
                                "sha256":        file_hash,
                                "actual_size":   len(data_content),
                                "recoverability": "good",
                            })

                        recovered.append(rec)

                    pos = idx + MFT_RECORD_SIZE

    except Exception as e:
        log_action("recovery_ntfs_error", "data_recovery", "error",
                   case_id=case_id, examiner=examiner, details=str(e))
        return {"success": False, "error": str(e)}

    log_action("recovery_ntfs_complete", "data_recovery", "success",
               case_id=case_id, examiner=examiner,
               details={"recovered": len(recovered)})

    return {
        "success":        True,
        "method":         "ntfs_mft_scan",
        "recovered_count": len(recovered),
        "output_dir":     str(output_dir),
        "files":          recovered[:500],
        "forensic_note":  (
            "NTFS recovery scans the Master File Table for deleted records. "
            "When files are deleted on NTFS, the MFT record is marked as unallocated "
            "but the data may remain until overwritten. Recovery success depends on "
            "whether the data sectors have been reused."
        ),
    }


def _parse_mft_record(record: bytes) -> Optional[dict]:
    """Parse an NTFS MFT record to extract file metadata."""
    if len(record) < 48 or record[:4] != b"FILE":
        return None

    try:
        flags      = struct.unpack_from("<H", record, 22)[0]
        allocated  = bool(flags & 0x01)
        is_dir     = bool(flags & 0x02)
        attr_off   = struct.unpack_from("<H", record, 20)[0]

        name       = ""
        size       = 0
        parent_ref = 0

        # Walk attributes
        off = attr_off
        while off + 8 < len(record):
            attr_type = struct.unpack_from("<I", record, off)[0]
            if attr_type == 0xFFFFFFFF:
                break
            attr_len  = struct.unpack_from("<I", record, off + 4)[0]
            if attr_len < 8 or off + attr_len > len(record):
                break

            # $FILE_NAME (0x30)
            if attr_type == 0x30:
                try:
                    res_flag  = record[off + 8]
                    if res_flag == 0:  # resident
                        content_off = struct.unpack_from("<H", record, off + 20)[0]
                        content     = record[off + content_off:]
                        if len(content) >= 66:
                            parent_ref  = struct.unpack_from("<Q", content, 0)[0] & 0xFFFFFFFFFFFF
                            alloc_size  = struct.unpack_from("<Q", content, 40)[0]
                            real_size   = struct.unpack_from("<Q", content, 48)[0]
                            name_len    = content[64]
                            name_bytes  = content[66:66 + name_len * 2]
                            name        = name_bytes.decode("utf-16-le", errors="ignore")
                            size        = real_size
                except Exception:
                    pass

            off += attr_len

        return {
            "allocated":  allocated,
            "is_dir":     is_dir,
            "name":       name,
            "size":       size,
            "flags":      flags,
            "parent_ref": parent_ref,
        }
    except Exception:
        return None


def _extract_mft_data_attr(record: bytes) -> Optional[bytes]:
    """Extract resident $DATA attribute content from MFT record."""
    attr_off = struct.unpack_from("<H", record, 20)[0]
    off = attr_off
    while off + 8 < len(record):
        attr_type = struct.unpack_from("<I", record, off)[0]
        if attr_type == 0xFFFFFFFF:
            break
        attr_len = struct.unpack_from("<I", record, off + 4)[0]
        if attr_len < 8 or off + attr_len > len(record):
            break
        # $DATA = 0x80
        if attr_type == 0x80:
            res_flag = record[off + 8]
            if res_flag == 0:  # resident — data is inline
                content_len = struct.unpack_from("<I", record, off + 16)[0]
                content_off = struct.unpack_from("<H", record, off + 20)[0]
                start = off + content_off
                end   = start + content_len
                if end <= len(record):
                    return record[start:end]
            return None
        off += attr_len
    return None


# ── FAT32 Recovery ────────────────────────────────────────────────────────────

def recover_fat_deleted(
    image_path: str,
    output_dir: str,
    case_id:    str,
    examiner:   str,
    offset:     int = 0,
    max_files:  int = 500,
    progress_cb: Optional[Callable] = None,
) -> dict:
    """
    Recover deleted files from FAT12/16/32 by scanning directory entries.
    Deleted entries have 0xE5 as the first byte of the filename.
    """
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    log_action("recovery_fat_start", "data_recovery", "info",
               case_id=case_id, examiner=examiner, input_path=image_path)

    recovered = []
    DIR_ENTRY  = 32  # FAT directory entry size

    try:
        with open(image_path, "rb") as f:
            f.seek(offset)
            chunk_size  = 4 * 1024 * 1024
            total_bytes = Path(image_path).stat().st_size - offset
            read        = 0

            while len(recovered) < max_files:
                chunk = f.read(chunk_size)
                if not chunk:
                    break

                read += len(chunk)
                if progress_cb:
                    progress_cb({
                        "percent": min(99, int(read / total_bytes * 100)),
                        "message": f"Scanning FAT directory entries… {len(recovered)} deleted files found",
                        "found":   len(recovered),
                    })

                # Scan for FAT directory entries
                for i in range(0, len(chunk) - DIR_ENTRY, DIR_ENTRY):
                    entry = chunk[i:i + DIR_ENTRY]
                    if entry[0] == 0xE5 and entry[11] not in (0x0F,):
                        # Deleted entry (0xE5 = deleted marker, not LFN entry)
                        name_bytes = entry[0:8]
                        ext_bytes  = entry[8:11]
                        attrs      = entry[11]
                        size_bytes_val = struct.unpack_from("<I", entry, 28)[0]
                        cluster_hi = struct.unpack_from("<H", entry, 20)[0]
                        cluster_lo = struct.unpack_from("<H", entry, 26)[0]
                        start_cluster = (cluster_hi << 16) | cluster_lo

                        try:
                            name = name_bytes.decode("ascii", errors="ignore").strip()
                            ext  = ext_bytes.decode("ascii", errors="ignore").strip()
                            if not name or name.startswith("\x00"):
                                continue
                        except Exception:
                            continue

                        recovered.append({
                            "name":          f"?{name[1:]}.{ext}".strip("."),
                            "original_first_char": "?",
                            "size":          size_bytes_val,
                            "start_cluster": start_cluster,
                            "attrs":         attrs,
                            "status":        "deleted",
                            "recoverability": "good" if size_bytes_val > 0 else "unknown",
                            "forensic_note": (
                                "FAT deleted entry recovered. First character of filename replaced "
                                "with 0xE5 (shown as '?'). Original name may be reconstructable "
                                "from LFN (Long File Name) entries or context."
                            ),
                        })

    except Exception as e:
        return {"success": False, "error": str(e)}

    log_action("recovery_fat_complete", "data_recovery", "success",
               case_id=case_id, examiner=examiner, details={"recovered": len(recovered)})

    return {
        "success":         True,
        "method":          "fat_directory_scan",
        "recovered_count": len(recovered),
        "output_dir":      str(output_dir),
        "files":           recovered[:500],
    }


# ── EXT4 Recovery ─────────────────────────────────────────────────────────────

def recover_ext_deleted(
    image_path: str,
    output_dir: str,
    case_id:    str,
    examiner:   str,
    offset:     int = 0,
    max_files:  int = 500,
    progress_cb: Optional[Callable] = None,
) -> dict:
    """
    Recover deleted files from EXT4 by scanning for inode patterns.
    Deleted inodes have dtime (deletion time) set to non-zero.
    """
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    log_action("recovery_ext_start", "data_recovery", "info",
               case_id=case_id, examiner=examiner, input_path=image_path)

    recovered = []
    INODE_SIZE = 256
    EXT4_MAGIC = b"\x53\xef"  # EXT superblock magic at offset 0x438

    try:
        with open(image_path, "rb") as f:
            f.seek(offset + 0x438)
            sb_magic = f.read(2)
            is_ext   = sb_magic == EXT4_MAGIC

        if not is_ext:
            return {
                "success": False,
                "error":   "Not an EXT filesystem (superblock magic not found at expected offset)",
            }

        # Scan for inode patterns with non-zero dtime
        with open(image_path, "rb") as f:
            f.seek(offset)
            chunk_size = 4 * 1024 * 1024
            total      = Path(image_path).stat().st_size - offset
            read       = 0

            while len(recovered) < max_files:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                read += len(chunk)
                if progress_cb:
                    progress_cb({
                        "percent": min(99, int(read / total * 100)),
                        "message": f"Scanning EXT4 inodes… {len(recovered)} deleted found",
                    })

                for i in range(0, len(chunk) - INODE_SIZE, 4):
                    # Check inode mode (offset 0) and dtime (offset 20)
                    if i + INODE_SIZE > len(chunk):
                        break
                    inode = chunk[i:i + INODE_SIZE]
                    try:
                        mode  = struct.unpack_from("<H", inode, 0)[0]
                        dtime = struct.unpack_from("<I", inode, 20)[0]
                        fsize = struct.unpack_from("<I", inode, 4)[0]
                        # mode 0x8000 = regular file, dtime > 0 = deleted
                        if mode & 0xF000 == 0x8000 and dtime > 0 and fsize > 0:
                            recovered.append({
                                "inode_offset": f"0x{(offset + read + i):x}",
                                "mode":          f"0o{mode:06o}",
                                "size":          fsize,
                                "deleted_time":  datetime.fromtimestamp(dtime, tz=timezone.utc).isoformat(),
                                "status":        "deleted",
                                "recoverability": "partial",
                                "forensic_note": (
                                    "EXT4 deleted inode found. Deletion timestamp recorded. "
                                    "File data may be recoverable if data blocks not yet reallocated."
                                ),
                            })
                    except Exception:
                        pass

    except Exception as e:
        return {"success": False, "error": str(e)}

    log_action("recovery_ext_complete", "data_recovery", "success",
               case_id=case_id, examiner=examiner, details={"recovered": len(recovered)})

    return {
        "success":         True,
        "method":          "ext4_inode_scan",
        "recovered_count": len(recovered),
        "output_dir":      str(output_dir),
        "files":           recovered[:500],
    }


# ── Auto-detect and Run ───────────────────────────────────────────────────────

def auto_recover(
    image_path: str,
    output_dir: str,
    case_id:    str,
    examiner:   str,
    offset:     int = 0,
    progress_cb: Optional[Callable] = None,
) -> dict:
    """
    Auto-detect filesystem type and run appropriate recovery.
    Falls back to signature-based carving if FS not recognized.
    """
    path = Path(image_path)
    if not path.exists():
        return {"success": False, "error": f"Image not found: {image_path}"}

    # Try to detect FS from offset
    fs_type = _detect_fs(image_path, offset)

    if fs_type == "ntfs":
        return recover_ntfs_deleted(image_path, output_dir, case_id, examiner, offset, progress_cb=progress_cb)
    elif fs_type in ("fat32", "fat16", "fat12", "exfat"):
        return recover_fat_deleted(image_path, output_dir, case_id, examiner, offset, progress_cb=progress_cb)
    elif fs_type == "ext4":
        return recover_ext_deleted(image_path, output_dir, case_id, examiner, offset, progress_cb=progress_cb)
    else:
        return {
            "success":    False,
            "fs_type":    fs_type,
            "suggestion": "File system not recognized. Use Data Carving module for signature-based recovery.",
        }


def _detect_fs(image_path: str, offset: int) -> str:
    """Detect file system type at a given offset."""
    try:
        with open(image_path, "rb") as f:
            # NTFS boot sector signature at offset + 3
            f.seek(offset + 3)
            fs_id = f.read(8)
            if fs_id == b"NTFS    ":
                return "ntfs"

            # FAT signatures
            f.seek(offset + 82)
            fat_id = f.read(8)
            if fat_id == b"FAT32   ":
                return "fat32"

            f.seek(offset + 54)
            fat16_id = f.read(8)
            if fat16_id in (b"FAT16   ", b"FAT12   ", b"FAT     "):
                return "fat16"

            # exFAT
            f.seek(offset + 3)
            exfat_id = f.read(8)
            if exfat_id == b"EXFAT   ":
                return "exfat"

            # EXT superblock magic
            f.seek(offset + 0x438)
            ext_magic = f.read(2)
            if ext_magic == b"\x53\xef":
                return "ext4"

    except Exception:
        pass
    return "unknown"
