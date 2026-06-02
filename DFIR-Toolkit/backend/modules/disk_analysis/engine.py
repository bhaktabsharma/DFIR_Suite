"""
DFIR Toolkit - Disk Analysis Engine
Analyzes forensic disk images in read-only mode.

Supports:
  - RAW/DD images (native)
  - E01 images (if pyewf installed)
  - Partition table parsing (MBR + GPT)
  - File system detection (NTFS, EXT4, FAT32, exFAT)
  - Artifact extraction: browser history, logs, registry hints,
    prefetch, shellbags, jump lists, recycle bin, USB history,
    recent files, event log hints, thumbnails, suspicious executables
  - Timeline generation
  - Automatic IOC flagging

CRITICAL: All analysis is strictly read-only. The source image is NEVER modified.
"""
import os
import re
import json
import struct
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from backend.config import TOOL_VERSION
from backend.core.audit_logger import log_action, log_error


# ── Image Format Detection ────────────────────────────────────────────────────

def detect_image_format(image_path: str) -> dict:
    """Detect the format and basic properties of a disk image."""
    path = Path(image_path)
    if not path.exists():
        return {"error": f"File not found: {image_path}"}

    size = path.stat().st_size
    ext  = path.suffix.lower()

    with open(path, "rb") as f:
        header = f.read(8)

    fmt = "unknown"
    if ext in (".raw", ".dd", ".img", ".bin"):
        fmt = "raw"
    elif ext in (".e01", ".E01"):
        fmt = "e01"
    elif ext in (".vmdk",):
        fmt = "vmdk"
    elif header[:4] == b"EVF\x09":
        fmt = "e01"
    else:
        fmt = "raw"  # assume raw for unknown extensions

    return {
        "path":       image_path,
        "format":     fmt,
        "size_bytes": size,
        "size_gb":    round(size / 1024**3, 3),
        "extension":  ext,
        "readable":   True,
    }


# ── Partition Table Parser ────────────────────────────────────────────────────

def parse_partition_table(image_path: str) -> dict:
    """
    Parse MBR or GPT partition table from a disk image.
    Identifies all partitions, file systems, and offsets.

    Forensic note: Partition table analysis reveals the disk structure.
    Hidden or deleted partitions can indicate anti-forensic activity.
    """
    path = Path(image_path)
    result = {
        "type":       "unknown",
        "partitions": [],
        "notes":      [],
    }

    try:
        with open(path, "rb") as f:
            mbr = f.read(512)

        # Check MBR signature
        if len(mbr) < 512:
            result["error"] = "Image too small to contain a valid MBR"
            return result

        mbr_sig = struct.unpack_from("<H", mbr, 510)[0]
        if mbr_sig != 0xAA55:
            result["notes"].append("No valid MBR boot signature (0xAA55) found.")

        # Check for GPT (at LBA1)
        with open(path, "rb") as f:
            f.seek(512)
            gpt_header = f.read(8)

        if gpt_header[:8] == b"EFI PART":
            result["type"] = "GPT"
            result["partitions"] = _parse_gpt(path)
            result["notes"].append("GPT partition table detected. Modern disk layout.")
        else:
            result["type"] = "MBR"
            result["partitions"] = _parse_mbr(mbr, path)
            result["notes"].append("MBR partition table detected.")

        # Add forensic context
        for part in result["partitions"]:
            part["forensic_note"] = _partition_forensic_note(part)

    except Exception as e:
        result["error"] = str(e)

    return result


def _parse_mbr(mbr: bytes, image_path: Path) -> list[dict]:
    """Parse MBR partition entries (4 primary partitions at offset 0x1BE)."""
    partitions = []
    PT_OFFSET  = 0x1BE
    PT_ENTRY   = 16

    type_names = {
        0x00: "Empty", 0x05: "Extended CHS", 0x06: "FAT16",
        0x07: "NTFS/exFAT", 0x0B: "FAT32 CHS", 0x0C: "FAT32 LBA",
        0x0E: "FAT16 LBA", 0x0F: "Extended LBA", 0x82: "Linux Swap",
        0x83: "Linux (EXT)", 0x8E: "Linux LVM", 0xAF: "HFS+",
        0xEB: "BFS", 0xEE: "GPT Protective MBR", 0xEF: "EFI System",
    }

    for i in range(4):
        offset = PT_OFFSET + i * PT_ENTRY
        entry  = mbr[offset:offset + PT_ENTRY]
        if len(entry) < PT_ENTRY:
            break

        status, _, _, ptype, _, _, lba_start, lba_count = struct.unpack_from("<BBBBBBII", entry)
        if lba_start == 0 and lba_count == 0:
            continue

        fs_type = type_names.get(ptype, f"Unknown (0x{ptype:02X})")
        partitions.append({
            "number":          i + 1,
            "type_code":       f"0x{ptype:02X}",
            "type_name":       fs_type,
            "bootable":        status == 0x80,
            "lba_start":       lba_start,
            "lba_count":       lba_count,
            "offset_bytes":    lba_start * 512,
            "size_bytes":      lba_count * 512,
            "size_gb":         round(lba_count * 512 / 1024**3, 3),
        })

    return partitions


def _parse_gpt(image_path: Path) -> list[dict]:
    """Parse GPT partition entries."""
    partitions = []
    GUID_TYPES = {
        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B": "EFI System",
        "E3C9E316-0B5C-4DB8-817D-F92DF00215AE": "Microsoft Reserved",
        "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7": "Basic Data (NTFS/FAT)",
        "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F": "Linux Swap",
        "0FC63DAF-8483-4772-8E79-3D69D8477DE4": "Linux Data (EXT)",
        "48465300-0000-11AA-AA11-00306543ECAC": "HFS+",
    }

    try:
        with open(image_path, "rb") as f:
            f.seek(512)
            gpt = f.read(92)
            if len(gpt) < 92:
                return partitions

            # GPT header fields
            part_entry_lba   = struct.unpack_from("<Q", gpt, 72)[0]
            num_parts        = struct.unpack_from("<I", gpt, 80)[0]
            part_entry_size  = struct.unpack_from("<I", gpt, 84)[0]

            f.seek(part_entry_lba * 512)
            for i in range(min(num_parts, 128)):
                entry = f.read(part_entry_size)
                if len(entry) < 128:
                    break
                type_guid  = _format_guid(entry[0:16])
                start_lba  = struct.unpack_from("<Q", entry, 32)[0]
                end_lba    = struct.unpack_from("<Q", entry, 40)[0]
                if start_lba == 0:
                    continue
                size_sectors = end_lba - start_lba + 1
                name_bytes   = entry[56:128]
                name         = name_bytes.decode("utf-16-le", errors="ignore").rstrip("\x00")
                partitions.append({
                    "number":       i + 1,
                    "type_guid":    type_guid,
                    "type_name":    GUID_TYPES.get(type_guid, "Unknown"),
                    "name":         name,
                    "lba_start":    start_lba,
                    "lba_count":    size_sectors,
                    "offset_bytes": start_lba * 512,
                    "size_bytes":   size_sectors * 512,
                    "size_gb":      round(size_sectors * 512 / 1024**3, 3),
                })
    except Exception:
        pass

    return partitions


def _format_guid(b: bytes) -> str:
    if len(b) < 16:
        return "00000000-0000-0000-0000-000000000000"
    p1 = struct.unpack_from("<I", b, 0)[0]
    p2 = struct.unpack_from("<H", b, 4)[0]
    p3 = struct.unpack_from("<H", b, 6)[0]
    return f"{p1:08X}-{p2:04X}-{p3:04X}-{b[8:10].hex().upper()}-{b[10:16].hex().upper()}"


def _partition_forensic_note(part: dict) -> str:
    notes = []
    t = part.get("type_name", "")
    if "NTFS" in t:
        notes.append("NTFS partition: supports MFT, USN Journal, ADS, NTFS permissions.")
    elif "EXT" in t or "Linux" in t:
        notes.append("Linux EXT partition: supports inodes, journal, extended attributes.")
    elif "FAT" in t:
        notes.append("FAT partition: common on USB drives. Simpler structure, easier file recovery.")
    elif "EFI" in t:
        notes.append("EFI System Partition: contains bootloader. Check for tampering.")
    if part.get("bootable"):
        notes.append("Partition is marked bootable.")
    return " ".join(notes) if notes else "Standard data partition."


# ── File System Artifact Extraction ──────────────────────────────────────────

def extract_artifacts(
    image_path: str,
    partition_offset: int = 0,
    case_id:    str = None,
    examiner:   str = None,
) -> dict:
    """
    Extract forensic artifacts from a disk image partition.
    All reads are strictly in read-only mode.
    Returns categorized artifacts with forensic explanations.
    """
    path = Path(image_path)
    log_action("extract_artifacts_start", "disk_analysis", "info",
               case_id=case_id, examiner=examiner,
               input_path=image_path,
               details={"offset": partition_offset})

    artifacts = {
        "strings":          _extract_disk_strings(path, partition_offset),
        "windows_paths":    _find_windows_artifact_paths(path, partition_offset),
        "browser_hints":    _find_browser_artifacts(path, partition_offset),
        "registry_hints":   _find_registry_artifacts(path, partition_offset),
        "prefetch_hints":   _find_prefetch_artifacts(path, partition_offset),
        "event_log_hints":  _find_event_log_hints(path, partition_offset),
        "recycle_bin":      _find_recycle_bin(path, partition_offset),
        "usb_history":      _find_usb_history(path, partition_offset),
        "executables":      _find_executables(path, partition_offset),
        "urls":             _find_urls_on_disk(path, partition_offset),
        "emails":           _find_emails_on_disk(path, partition_offset),
        "credentials":      _find_credential_hints(path, partition_offset),
        "suspicious":       [],
    }

    artifacts["suspicious"] = _correlate_disk_suspicious(artifacts)
    artifacts["timeline"]   = _build_artifact_timeline(artifacts)

    log_action("extract_artifacts_complete", "disk_analysis", "success",
               case_id=case_id, examiner=examiner, input_path=image_path,
               details={"suspicious_count": len(artifacts["suspicious"])})

    return artifacts


def _extract_disk_strings(path: Path, offset: int) -> dict:
    """Extract strings from the disk image for artifact hunting."""
    strings    = []
    chunk_size = 2 * 1024 * 1024
    str_re     = re.compile(rb'[\x20-\x7e]{8,200}')
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            read = 0
            while read < 32 * 1024 * 1024 and len(strings) < 3000:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                for m in str_re.findall(chunk):
                    strings.append(m.decode("ascii", errors="ignore"))
                read += chunk_size
    except Exception as e:
        return {"error": str(e)}
    return {"count": len(strings), "sample": strings[:100]}


def _find_windows_artifact_paths(path: Path, offset: int) -> dict:
    """Find Windows file system paths indicating user activity."""
    path_re = re.compile(rb'[A-Za-z]:\\(?:[^\x00\r\n<>|*?"]{3,180})', re.IGNORECASE)
    paths   = set()
    interest = []
    high_interest_dirs = [
        "\\Users\\", "\\AppData\\", "\\Temp\\", "\\Downloads\\",
        "\\Desktop\\", "\\Documents\\", "\\Recent\\", "\\Prefetch\\",
        "\\System32\\", "\\Windows\\Temp", "\\Recycle"
    ]
    chunk_size = 2 * 1024 * 1024
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            read = 0
            while read < 64 * 1024 * 1024 and len(paths) < 2000:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                for m in path_re.findall(chunk):
                    p = m.decode("ascii", errors="ignore").strip()
                    if 5 < len(p) < 180:
                        paths.add(p)
                read += chunk_size
    except Exception:
        pass

    path_list = sorted(paths)
    for p in path_list:
        for d in high_interest_dirs:
            if d.lower() in p.lower():
                interest.append({
                    "path":     p,
                    "category": d.strip("\\"),
                    "note":     f"File referenced from {d} — forensically significant.",
                })
                break

    return {"count": len(path_list), "paths": path_list[:150], "high_interest": interest[:50]}


def _find_browser_artifacts(path: Path, offset: int) -> dict:
    """Detect browser artifact file names and URL patterns in image."""
    browser_files = [
        "History", "Cookies", "Cache", "Web Data", "Login Data",
        "Bookmarks", "places.sqlite", "cookies.sqlite", "formhistory.sqlite",
        "WebCacheV01.dat", "index.dat", "WebCache", "visited_links",
    ]
    patterns = [re.compile(re.escape(f).encode(), re.IGNORECASE) for f in browser_files]
    found    = []
    chunk_size = 2 * 1024 * 1024
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            read = 0
            while read < 64 * 1024 * 1024:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                for i, pat in enumerate(patterns):
                    if pat.search(chunk):
                        found.append({
                            "artifact":     browser_files[i],
                            "found_at_mb":  round((offset + read) / 1024**2),
                            "description":  _browser_file_description(browser_files[i]),
                            "severity":     "medium",
                        })
                read += chunk_size
    except Exception:
        pass
    unique = {f["artifact"]: f for f in found}
    return {"count": len(unique), "artifacts": list(unique.values())}


def _browser_file_description(name: str) -> str:
    desc = {
        "History":          "Browser history — URLs visited with timestamps",
        "Cookies":          "Browser cookies — session tokens, tracking data",
        "Login Data":       "Saved credentials (Chrome) — usernames, encrypted passwords",
        "Web Data":         "Autofill data — form history, credit card hints",
        "places.sqlite":    "Firefox history and bookmarks database",
        "cookies.sqlite":   "Firefox cookies",
        "formhistory.sqlite": "Firefox form auto-fill history",
        "WebCacheV01.dat":  "Internet Explorer/Edge web cache",
        "index.dat":        "Legacy IE browsing history",
    }
    return desc.get(name, f"Browser artifact: {name}")


def _find_registry_artifacts(path: Path, offset: int) -> dict:
    """Detect Windows registry hive references in disk image."""
    hive_names  = [b"NTUSER.DAT", b"SAM", b"SECURITY", b"SOFTWARE", b"SYSTEM",
                   b"USRCLASS.DAT", b"AMCACHE.HVE"]
    reg_keys    = [b"CurrentVersion\\Run", b"Winlogon", b"AppInit_DLLs",
                   b"Image File Execution", b"Services", b"BootExecute"]
    found_hives = []
    found_keys  = []
    chunk_size  = 2 * 1024 * 1024
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            read = 0
            while read < 64 * 1024 * 1024:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                for hive in hive_names:
                    if hive in chunk.upper():
                        found_hives.append(hive.decode("ascii"))
                for key in reg_keys:
                    if key in chunk:
                        found_keys.append({
                            "key":    key.decode("ascii"),
                            "note":   "Possible persistence mechanism",
                            "severity": "high",
                        })
                read += chunk_size
    except Exception:
        pass
    return {
        "hives_detected": list(set(found_hives)),
        "keys_of_interest": list({k["key"]: k for k in found_keys}.values()),
        "forensic_note": (
            "Registry hives store OS configuration, user settings, and installed programs. "
            "Run and RunOnce keys are used by malware for persistence."
        ),
    }


def _find_prefetch_artifacts(path: Path, offset: int) -> dict:
    """Detect Windows Prefetch file signatures (.pf files)."""
    # Prefetch files start with SCCA or MAM header
    pf_headers = [b"SCCA", b"MAM\x04"]
    found = []
    chunk_size = 2 * 1024 * 1024
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            read = 0
            while read < 32 * 1024 * 1024 and len(found) < 100:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                for hdr in pf_headers:
                    pos = 0
                    while True:
                        idx = chunk.find(hdr, pos)
                        if idx == -1:
                            break
                        found.append({
                            "header":   hdr.decode("ascii"),
                            "offset":   f"0x{(offset + read + idx):016x}",
                        })
                        pos = idx + 4
                read += chunk_size
    except Exception:
        pass
    return {
        "count": len(found),
        "entries": found[:50],
        "forensic_note": (
            "Prefetch files record program execution evidence. "
            "Each .pf file shows when an application was last run and how many times. "
            "Critical for establishing timeline and detecting malware execution."
        ),
    }


def _find_event_log_hints(path: Path, offset: int) -> dict:
    """Detect Windows Event Log markers."""
    evtx_sig = b"ElfFile\x00"
    found = []
    chunk_size = 2 * 1024 * 1024
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            read = 0
            while read < 64 * 1024 * 1024 and len(found) < 20:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                pos = 0
                while True:
                    idx = chunk.find(evtx_sig, pos)
                    if idx == -1:
                        break
                    found.append({"offset": f"0x{(offset + read + idx):016x}", "type": "EVTX"})
                    pos = idx + 8
                read += chunk_size
    except Exception:
        pass
    return {
        "count": len(found),
        "entries": found,
        "forensic_note": (
            "Windows Event Logs (EVTX) record system events, login attempts, service changes, "
            "and security events. Critical for establishing what happened and when."
        ),
    }


def _find_recycle_bin(path: Path, offset: int) -> dict:
    """Detect Recycle Bin artifacts ($I and $R files)."""
    patterns = [b"$I", b"$R", b"$RECYCLE.BIN", b"RECYCLED", b"Recycler"]
    found = set()
    chunk_size = 2 * 1024 * 1024
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            read = 0
            while read < 32 * 1024 * 1024:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                for p in patterns:
                    if p in chunk:
                        found.add(p.decode("ascii", errors="ignore"))
                read += chunk_size
    except Exception:
        pass
    return {
        "patterns_found": list(found),
        "count": len(found),
        "forensic_note": (
            "Recycle Bin artifacts ($I and $R files) reveal deleted files. "
            "$I files contain original path and deletion timestamp. "
            "$R files contain the actual deleted file content."
        ),
    }


def _find_usb_history(path: Path, offset: int) -> dict:
    """Detect USB device connection history."""
    usb_patterns = [b"USBSTOR", b"VID_", b"PID_", b"USB\\VID", b"RemovableStorage"]
    found = set()
    chunk_size = 2 * 1024 * 1024
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            read = 0
            while read < 32 * 1024 * 1024:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                for p in usb_patterns:
                    if p in chunk:
                        found.add(p.decode("ascii"))
                read += chunk_size
    except Exception:
        pass
    return {
        "indicators": list(found),
        "detected": len(found) > 0,
        "forensic_note": (
            "USB history reveals removable devices connected to this system. "
            "USBSTOR registry entries record Vendor ID (VID), Product ID (PID), "
            "device serial number, and first/last connection timestamps."
        ),
    }


def _find_executables(path: Path, offset: int) -> dict:
    """Find executable PE headers and PowerShell/script artifacts."""
    suspicious = []
    script_pats = [b"powershell", b"cmd.exe", b"wscript", b"cscript",
                   b"mshta", b"rundll32", b"regsvr32", b"certutil",
                   b"bitsadmin", b"wmic", b"net user", b"net localgroup"]
    chunk_size = 2 * 1024 * 1024
    pe_count   = 0
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            read = 0
            while read < 64 * 1024 * 1024:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                # Count PE headers
                pe_count += chunk.count(b"MZ")
                # Find suspicious commands
                for pat in script_pats:
                    if pat.lower() in chunk.lower():
                        suspicious.append({
                            "pattern":  pat.decode("ascii"),
                            "severity": "high" if pat in [b"powershell", b"mshta", b"certutil", b"bitsadmin"] else "medium",
                            "note":     _lolbas_note(pat.decode("ascii")),
                        })
                read += chunk_size
    except Exception:
        pass
    unique = {s["pattern"]: s for s in suspicious}
    return {
        "pe_count":         pe_count,
        "suspicious_cmds":  list(unique.values()),
        "forensic_note": (
            "LOLBaS (Living Off the Land Binaries and Scripts) are legitimate Windows tools "
            "abused by attackers to execute malicious code. "
            "PowerShell, certutil, mshta, and bitsadmin are frequently abused."
        ),
    }


def _lolbas_note(cmd: str) -> str:
    notes = {
        "powershell":  "PowerShell — frequently used for malware execution, downloading payloads, encoded commands",
        "mshta":       "MSHTA — executes HTA files, commonly used in phishing attacks",
        "certutil":    "CertUtil — can download files and decode Base64, abused for payload delivery",
        "bitsadmin":   "BITSAdmin — background download utility, used for stealthy file downloads",
        "rundll32":    "RunDLL32 — executes DLL functions, often used to load malicious DLLs",
        "regsvr32":    "RegSvr32 — registers COM objects, used for DLL execution (Squiblydoo technique)",
        "wmic":        "WMIC — WMI command line, used for lateral movement and persistence",
        "net user":    "Net User — user account management, used to add backdoor accounts",
    }
    return notes.get(cmd.lower(), f"Command: {cmd} — investigate usage context")


def _find_urls_on_disk(path: Path, offset: int) -> dict:
    url_re  = re.compile(rb'https?://[^\x00\s<>"]{8,200}', re.IGNORECASE)
    urls    = set()
    chunk_size = 2 * 1024 * 1024
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            read = 0
            while read < 32 * 1024 * 1024 and len(urls) < 1000:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                for m in url_re.findall(chunk):
                    urls.add(m.decode("ascii", errors="ignore").rstrip(".,;)\"'"))
                read += chunk_size
    except Exception:
        pass
    return {"count": len(urls), "urls": sorted(urls)[:100]}


def _find_emails_on_disk(path: Path, offset: int) -> dict:
    email_re = re.compile(rb'[a-zA-Z0-9._%+\-]{1,64}@[a-zA-Z0-9.\-]{1,64}\.[a-zA-Z]{2,10}')
    emails   = set()
    chunk_size = 2 * 1024 * 1024
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            read = 0
            while read < 32 * 1024 * 1024 and len(emails) < 500:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                for m in email_re.findall(chunk):
                    emails.add(m.decode("ascii", errors="ignore").lower())
                read += chunk_size
    except Exception:
        pass
    return {"count": len(emails), "emails": sorted(emails)[:100]}


def _find_credential_hints(path: Path, offset: int) -> dict:
    """Look for credential-related strings (hashes, tokens, passwords)."""
    cred_pats = [
        (re.compile(rb'[a-fA-F0-9]{32}'), "MD5 hash"),
        (re.compile(rb'[a-fA-F0-9]{40}'), "SHA1 hash"),
        (re.compile(rb'[a-fA-F0-9]{64}'), "SHA256 hash"),
        (re.compile(rb'password\s*[=:]\s*[^\x00\r\n]{3,50}', re.IGNORECASE), "password field"),
        (re.compile(rb'passwd\s*[=:]\s*[^\x00\r\n]{3,50}',   re.IGNORECASE), "passwd field"),
        (re.compile(rb'Bearer\s+[A-Za-z0-9\-_=\.]{20,200}'), "Bearer token"),
        (re.compile(rb'Authorization:\s*[^\r\n]{10,100}'),    "HTTP auth header"),
        (re.compile(rb'NTLM [A-Za-z0-9+/=]{20,200}'),        "NTLM auth hash"),
    ]
    found = []
    chunk_size = 2 * 1024 * 1024
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            read = 0
            while read < 16 * 1024 * 1024 and len(found) < 50:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                for pat, label in cred_pats:
                    if pat.search(chunk):
                        found.append({
                            "type":     label,
                            "severity": "high" if "password" in label or "token" in label else "medium",
                            "note":     f"Potential {label} found in disk image",
                        })
                read += chunk_size
    except Exception:
        pass
    unique = {f["type"]: f for f in found}
    return {
        "count": len(unique),
        "items": list(unique.values()),
        "forensic_note": (
            "⚠️  Credential artifacts may indicate stored passwords, session tokens, "
            "or authentication data. Handle carefully — do not disclose in public reports."
        ),
    }


def _correlate_disk_suspicious(artifacts: dict) -> list:
    """Generate prioritized suspicious findings list from all artifacts."""
    items = []

    # Browser artifacts
    for a in artifacts.get("browser_hints", {}).get("artifacts", []):
        items.append({
            "category": "browser",
            "artifact": a["artifact"],
            "severity": a.get("severity", "medium"),
            "what":     f"Browser artifact detected: {a['artifact']}",
            "why":      a.get("description", ""),
            "where":    "Disk image scan",
            "impact":   "Browser history and cookies reveal user activity, visited URLs, and session data.",
        })

    # Registry persistence
    for k in artifacts.get("registry_hints", {}).get("keys_of_interest", []):
        items.append({
            "category": "registry",
            "artifact": k["key"],
            "severity": "high",
            "what":     f"Registry persistence key: {k['key']}",
            "why":      k.get("note", ""),
            "where":    "Registry artifact in disk image",
            "impact":   "Malware may be configured to auto-start. Investigate immediately.",
        })

    # Suspicious executables
    for s in artifacts.get("executables", {}).get("suspicious_cmds", []):
        items.append({
            "category": "lolbas",
            "artifact": s["pattern"],
            "severity": s.get("severity", "high"),
            "what":     f"LOLBaS command found: {s['pattern']}",
            "why":      s.get("note", ""),
            "where":    "Disk image strings scan",
            "impact":   "Legitimate tool abused for malicious activity.",
        })

    # Credentials
    for c in artifacts.get("credentials", {}).get("items", []):
        items.append({
            "category": "credentials",
            "artifact": c["type"],
            "severity": c.get("severity", "high"),
            "what":     c.get("note", ""),
            "why":      "Credentials in plaintext or recoverable form on disk",
            "where":    "Disk image credential scan",
            "impact":   "May represent credential theft or stored sensitive authentication data.",
        })

    sev = {"critical":0,"high":1,"medium":2,"low":3,"info":4}
    items.sort(key=lambda x: sev.get(x.get("severity","info"),4))
    return items


def _build_artifact_timeline(artifacts: dict) -> list:
    """Build a rough timeline from artifact hints."""
    timeline = []
    # Prefetch gives execution hints
    for pf in artifacts.get("prefetch_hints", {}).get("entries", []):
        timeline.append({
            "type":      "execution",
            "artifact":  "Prefetch",
            "offset":    pf.get("offset"),
            "note":      "Program execution evidence (Prefetch)",
        })
    return timeline[:50]


# ── Full Image Analysis ───────────────────────────────────────────────────────

def analyze_image(
    image_path: str,
    case_id:    str,
    examiner:   str,
) -> dict:
    """
    Full disk image analysis pipeline.
    Detects format → parses partitions → extracts artifacts → generates summary.
    """
    path = Path(image_path)
    if not path.exists():
        return {"success": False, "error": f"Image not found: {image_path}"}

    log_action("disk_analysis_start", "disk_analysis", "info",
               case_id=case_id, examiner=examiner, input_path=image_path)

    fmt_info   = detect_image_format(image_path)
    partitions = parse_partition_table(image_path)
    artifacts  = extract_artifacts(image_path, 0, case_id, examiner)

    # Try partition-aware extraction
    part_artifacts = []
    for part in partitions.get("partitions", []):
        offset = part.get("offset_bytes", 0)
        if offset > 0:
            pa = extract_artifacts(image_path, offset, case_id, examiner)
            pa["partition_info"] = part
            part_artifacts.append(pa)

    summary = {
        "image_format":   fmt_info.get("format", "unknown"),
        "size_gb":        fmt_info.get("size_gb", 0),
        "partition_type": partitions.get("type", "unknown"),
        "partition_count": len(partitions.get("partitions", [])),
        "total_suspicious": len(artifacts.get("suspicious", [])),
        "browser_artifacts": artifacts.get("browser_hints", {}).get("count", 0),
        "registry_keys":     len(artifacts.get("registry_hints", {}).get("keys_of_interest", [])),
        "prefetch_entries":  artifacts.get("prefetch_hints", {}).get("count", 0),
        "event_logs":        artifacts.get("event_log_hints", {}).get("count", 0),
        "urls_found":        artifacts.get("urls", {}).get("count", 0),
        "credential_hints":  artifacts.get("credentials", {}).get("count", 0),
    }

    log_action("disk_analysis_complete", "disk_analysis", "success",
               case_id=case_id, examiner=examiner, input_path=image_path,
               details=summary)

    return {
        "success":         True,
        "format_info":     fmt_info,
        "partitions":      partitions,
        "artifacts":       artifacts,
        "part_artifacts":  part_artifacts,
        "summary":         summary,
        "metadata": {
            "image_path":   image_path,
            "analyzed_at":  datetime.now(timezone.utc).isoformat(),
            "case_id":      case_id,
            "examiner":     examiner,
            "tool_version": TOOL_VERSION,
        },
    }
