"""
DFIR Toolkit - RAM Capture Engine
Captures live system memory safely using trusted acquisition tools.

Supported tools (auto-detected):
  Windows: WinPmem, AVML (Windows build), built-in fallback
  Linux:   LiME (kernel module), AVML, /proc/kcore fallback

IMPORTANT: This module NEVER modifies system memory.
           Always captures to a separate output file.
           Requires Administrator (Windows) or root (Linux).
"""
import os
import sys
import subprocess
import platform
import shutil
import json
import ctypes
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Generator

import psutil

from backend.config import TOOL_VERSION
from backend.core.hash_manager    import hash_file
from backend.core.audit_logger    import log_action, log_error
from backend.core.evidence_manager import register_evidence, get_case_folder

# Tools directory (place WinPmem/AVML/LiME here)
TOOLS_DIR = Path(__file__).parent / "tools"
TOOLS_DIR.mkdir(exist_ok=True)

OS = platform.system()  # "Windows" or "Linux"


# ── Permission Checks ─────────────────────────────────────────────────────────

def check_admin() -> dict:
    """Check if running with Administrator / root privileges."""
    if OS == "Windows":
        try:
            is_admin = ctypes.windll.shell32.IsUserAnAdmin()
        except Exception:
            is_admin = False
    else:
        is_admin = (os.geteuid() == 0)

    return {
        "is_admin":  bool(is_admin),
        "os":        OS,
        "required":  True,
        "message":   (
            "Administrator privileges confirmed. Safe to proceed."
            if is_admin else
            "⚠️  Administrator/root privileges required for RAM capture. "
            "Please restart the tool as Administrator (Windows) or with sudo (Linux)."
        ),
    }


# ── Tool Detection ────────────────────────────────────────────────────────────

def detect_capture_tools() -> dict:
    """
    Detect which RAM capture tools are available.
    Returns a dict of tool_name -> {available, path, description}.
    """
    tools = {}

    if OS == "Windows":
        # WinPmem
        wmem = TOOLS_DIR / "winpmem.exe"
        tools["winpmem"] = {
            "available":   wmem.exists(),
            "path":        str(wmem) if wmem.exists() else None,
            "description": "WinPmem — fastest Windows RAM capture. Recommended.",
            "url":         "https://github.com/Velocidex/WinPmem/releases",
        }
        # AVML (Windows build)
        avml = TOOLS_DIR / "avml.exe"
        tools["avml"] = {
            "available":   avml.exists(),
            "path":        str(avml) if avml.exists() else None,
            "description": "AVML — Microsoft memory acquisition tool.",
            "url":         "https://github.com/microsoft/avml/releases",
        }

    else:  # Linux
        # AVML
        avml = TOOLS_DIR / "avml"
        tools["avml"] = {
            "available":   avml.exists(),
            "path":        str(avml) if avml.exists() else None,
            "description": "AVML — Microsoft memory acquisition tool for Linux.",
            "url":         "https://github.com/microsoft/avml/releases",
        }
        # LiME (kernel module must be pre-compiled)
        lime = TOOLS_DIR / "lime.ko"
        tools["lime"] = {
            "available":   lime.exists(),
            "path":        str(lime) if lime.exists() else None,
            "description": "LiME — Linux Memory Extractor kernel module.",
            "url":         "https://github.com/504ensicsLabs/LiME",
        }
        # /proc/kcore fallback
        tools["kcore"] = {
            "available":   Path("/proc/kcore").exists(),
            "path":        "/proc/kcore",
            "description": "/proc/kcore — Linux kernel core memory (limited, fallback only).",
            "url":         None,
        }

    return tools


# ── System Memory Info ────────────────────────────────────────────────────────

def get_memory_info() -> dict:
    """
    Return detailed system memory information before capture.
    Used to plan acquisition and estimate dump file size.
    """
    vm = psutil.virtual_memory()
    sp = psutil.swap_memory()

    processes = []
    try:
        for p in sorted(psutil.process_iter(["pid","name","memory_info","status"]),
                        key=lambda x: x.info["memory_info"].rss if x.info["memory_info"] else 0,
                        reverse=True)[:20]:
            info = p.info
            processes.append({
                "pid":    info["pid"],
                "name":   info["name"],
                "rss_mb": round((info["memory_info"].rss if info["memory_info"] else 0) / 1024**2, 1),
                "status": info["status"],
            })
    except Exception:
        pass

    return {
        "total_bytes":   vm.total,
        "total_gb":      round(vm.total / 1024**3, 2),
        "available_gb":  round(vm.available / 1024**3, 2),
        "used_percent":  vm.percent,
        "swap_total_gb": round(sp.total / 1024**3, 2),
        "swap_used_gb":  round(sp.used / 1024**3, 2),
        "expected_dump_size_gb": round(vm.total / 1024**3, 2),
        "top_processes": processes,
        "os":            OS,
        "hostname":      platform.node(),
        "platform":      platform.platform(),
    }


# ── RAM Capture ───────────────────────────────────────────────────────────────

class CaptureProgress:
    """Tracks capture progress for streaming to UI."""
    def __init__(self, total_bytes: int):
        self.total_bytes    = total_bytes
        self.captured_bytes = 0
        self.start_time     = datetime.now(timezone.utc)
        self.status         = "running"
        self.message        = ""

    def percent(self) -> float:
        if not self.total_bytes:
            return 0.0
        return min(100.0, round(self.captured_bytes / self.total_bytes * 100, 1))

    def elapsed_seconds(self) -> float:
        return (datetime.now(timezone.utc) - self.start_time).total_seconds()

    def speed_mbps(self) -> float:
        elapsed = self.elapsed_seconds()
        if elapsed < 0.1:
            return 0.0
        return round((self.captured_bytes / 1024**2) / elapsed, 1)

    def eta_seconds(self) -> int:
        speed = self.speed_mbps() * 1024**2
        if speed < 1:
            return -1
        remaining = self.total_bytes - self.captured_bytes
        return int(remaining / speed)

    def to_dict(self) -> dict:
        return {
            "status":          self.status,
            "message":         self.message,
            "percent":         self.percent(),
            "captured_bytes":  self.captured_bytes,
            "total_bytes":     self.total_bytes,
            "elapsed_seconds": round(self.elapsed_seconds(), 1),
            "speed_mbps":      self.speed_mbps(),
            "eta_seconds":     self.eta_seconds(),
        }


def capture_ram(
    output_dir:    str,
    case_id:       str,
    examiner:      str,
    tool:          str     = "auto",
    notes:         str     = "",
    progress_cb=None,
) -> dict:
    """
    Perform live RAM capture.

    Parameters
    ----------
    output_dir  : Directory to save the dump file
    case_id     : Active case ID for evidence registration
    examiner    : Examiner name for chain of custody
    tool        : 'auto' | 'winpmem' | 'avml' | 'lime' | 'kcore'
    notes       : Additional chain-of-custody notes
    progress_cb : Optional callable(progress_dict) for progress updates

    Returns
    -------
    dict with capture result, hashes, evidence item, and metadata
    """
    ts = datetime.now(timezone.utc)

    # Admin check
    admin = check_admin()
    if not admin["is_admin"]:
        return {
            "success": False,
            "error":   admin["message"],
            "type":    "permission_denied",
        }

    # Detect tools
    available = detect_capture_tools()

    # Select tool
    selected_tool = _select_tool(tool, available)
    if not selected_tool:
        return {
            "success": False,
            "error":   (
                "No RAM capture tool found. Please place WinPmem (Windows) or "
                "AVML/LiME (Linux) in the tools/ directory. See docs/installation.md."
            ),
            "type":         "tool_not_found",
            "tools_dir":    str(TOOLS_DIR),
            "available":    available,
        }

    # Prepare output path
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp_str = ts.strftime("%Y%m%d_%H%M%S")
    filename      = f"ram_dump_{case_id}_{timestamp_str}.raw"
    output_path   = output_dir / filename

    log_action("ram_capture_start", "ram_capture", "info",
               case_id=case_id, examiner=examiner,
               details={"tool": selected_tool, "output": str(output_path)})

    # Get memory size for progress tracking
    mem_info  = get_memory_info()
    total_bytes = mem_info["total_bytes"]
    progress    = CaptureProgress(total_bytes)

    if progress_cb:
        progress.message = f"Starting RAM capture using {selected_tool}…"
        progress_cb(progress.to_dict())

    # Run capture
    capture_result = _run_capture(selected_tool, available, str(output_path), progress, progress_cb)

    if not capture_result["success"]:
        log_error("ram_capture", capture_result.get("error","Unknown error"), case_id, examiner)
        return capture_result

    # Hash the dump file
    if progress_cb:
        progress.message = "Computing SHA256 and MD5 hashes…"
        progress_cb(progress.to_dict())

    hash_result = hash_file(str(output_path), case_id, note="ram_capture_post")

    # Chain of custody metadata
    metadata = _build_metadata(
        case_id, examiner, selected_tool, str(output_path),
        hash_result, mem_info, ts, notes
    )

    # Save metadata JSON alongside dump
    meta_path = output_path.with_suffix(".meta.json")
    meta_path.write_text(json.dumps(metadata, indent=2, default=str))

    # Register as evidence
    ev_item = register_evidence(
        case_id       = case_id,
        name          = f"RAM Dump — {platform.node()} — {timestamp_str}",
        evidence_type = "memory_dump",
        examiner      = examiner,
        source_path   = f"Live RAM — {platform.node()}",
        stored_path   = str(output_path),
        sha256        = hash_result.sha256,
        md5           = hash_result.md5,
        size          = hash_result.size,
        notes         = notes or f"Captured using {selected_tool}",
        module        = "ram_capture",
    )

    log_action("ram_capture_complete", "ram_capture", "success",
               case_id=case_id, examiner=examiner,
               output_path=str(output_path),
               details={"sha256": hash_result.sha256, "size_gb": round(hash_result.size/1024**3,2)})

    if progress_cb:
        progress.status  = "complete"
        progress.message = "RAM capture complete. Hashes verified."
        progress_cb(progress.to_dict())

    return {
        "success":      True,
        "output_path":  str(output_path),
        "meta_path":    str(meta_path),
        "sha256":       hash_result.sha256,
        "md5":          hash_result.md5,
        "size_bytes":   hash_result.size,
        "size_gb":      round(hash_result.size / 1024**3, 2),
        "tool_used":    selected_tool,
        "evidence_id":  ev_item["id"] if ev_item else None,
        "metadata":     metadata,
    }


# ── Internal Helpers ──────────────────────────────────────────────────────────

def _select_tool(requested: str, available: dict) -> Optional[str]:
    """Pick the best available capture tool."""
    if requested != "auto":
        if available.get(requested, {}).get("available"):
            return requested
        return None  # specifically requested tool not found

    # Auto-selection priority
    if OS == "Windows":
        priority = ["winpmem", "avml"]
    else:
        priority = ["avml", "lime", "kcore"]

    for t in priority:
        if available.get(t, {}).get("available"):
            return t
    return None


def _run_capture(tool: str, available: dict, output_path: str,
                 progress: CaptureProgress, progress_cb) -> dict:
    """Execute the chosen capture tool as a subprocess."""
    tool_path = available[tool]["path"]

    if tool == "winpmem":
        cmd = [tool_path, output_path]
    elif tool == "avml":
        cmd = [tool_path, output_path]
    elif tool == "lime":
        # LiME loads as kernel module
        cmd = ["insmod", tool_path, f"path={output_path}", "format=lime"]
    elif tool == "kcore":
        # Fallback: copy /proc/kcore (limited but no extra tools needed)
        cmd = ["dd", f"if={tool_path}", f"of={output_path}", "bs=1M"]
    else:
        return {"success": False, "error": f"Unknown tool: {tool}"}

    try:
        process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        # Poll for progress by watching output file size
        import time
        while process.poll() is None:
            time.sleep(0.5)
            try:
                current_size = Path(output_path).stat().st_size
                progress.captured_bytes = current_size
                if progress_cb:
                    progress.message = (
                        f"Capturing… {round(current_size/1024**2,0):.0f} MB / "
                        f"{round(progress.total_bytes/1024**2,0):.0f} MB "
                        f"({progress.speed_mbps()} MB/s)"
                    )
                    progress_cb(progress.to_dict())
            except FileNotFoundError:
                pass

        stdout, stderr = process.communicate()

        if process.returncode != 0:
            return {
                "success": False,
                "error":   f"{tool} exited with code {process.returncode}: {stderr.strip()}",
                "stderr":  stderr,
            }

        if not Path(output_path).exists():
            return {
                "success": False,
                "error":   f"Capture tool ran but no output file was created: {output_path}",
            }

        return {"success": True, "stdout": stdout, "stderr": stderr}

    except FileNotFoundError:
        return {"success": False, "error": f"Tool not found at path: {tool_path}"}
    except Exception as e:
        return {"success": False, "error": str(e)}


def _build_metadata(case_id, examiner, tool, output_path,
                    hash_result, mem_info, ts, notes) -> dict:
    """Build chain-of-custody metadata for the capture."""
    return {
        "chain_of_custody": {
            "case_id":       case_id,
            "examiner":      examiner,
            "acquisition_time": ts.isoformat(),
            "tool_used":     tool,
            "tool_version":  TOOL_VERSION,
            "notes":         notes,
        },
        "source": {
            "hostname":      platform.node(),
            "os":            platform.system(),
            "os_version":    platform.version(),
            "architecture":  platform.machine(),
            "total_ram_gb":  mem_info["total_gb"],
        },
        "acquisition": {
            "output_path":   output_path,
            "format":        "raw",
            "sha256":        hash_result.sha256,
            "md5":           hash_result.md5,
            "size_bytes":    hash_result.size,
            "size_gb":       round(hash_result.size / 1024**3, 2),
            "hashed_at":     hash_result.computed_at,
        },
        "top_processes_at_capture": mem_info.get("top_processes", [])[:10],
    }
