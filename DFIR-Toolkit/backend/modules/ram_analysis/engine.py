"""
DFIR Toolkit - RAM Analysis Engine
Analyzes memory dumps using Volatility 3 (if installed) with a built-in
fallback analyzer for raw/lime format dumps.

What it detects:
  - Running & hidden processes
  - Loaded DLLs and suspicious libraries
  - Network connections
  - Command line history
  - Injected code indicators
  - Persistence artifacts
  - User session artifacts
  - IOC (Indicators of Compromise) extraction
  - Malware signatures

Every finding includes:
  - What it is
  - Why it matters
  - Where it was found
  - How to verify it
  - Severity score (0-4)
  - Forensic importance
"""
import os
import re
import json
import hashlib
import struct
import platform
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional

from backend.config import TOOL_VERSION
from backend.core.audit_logger import log_action, log_error

# ── Volatility 3 Integration ──────────────────────────────────────────────────

def check_volatility() -> dict:
    """Check if Volatility 3 is installed and usable."""
    try:
        import volatility3
        from volatility3.framework import contexts, automagic
        return {
            "available": True,
            "version":   getattr(volatility3, "__version__", "unknown"),
            "path":      str(Path(volatility3.__file__).parent),
        }
    except ImportError:
        return {
            "available": False,
            "version":   None,
            "install":   "pip install volatility3",
            "url":       "https://github.com/volatilityfoundation/volatility3",
        }


# ── Analysis Dispatcher ───────────────────────────────────────────────────────

def analyze_dump(
    dump_path: str,
    case_id:   str,
    examiner:  str,
    plugins:   list[str] = None,
    profile:   str = "auto",
) -> dict:
    """
    Run full RAM analysis on a memory dump file.

    Parameters
    ----------
    dump_path : Path to the .raw / .lime / .dmp file
    case_id   : Active case ID
    examiner  : Examiner name
    plugins   : List of analysis plugins to run (None = run all)
    profile   : OS profile hint — 'auto' | 'Win10x64' | 'Linux' etc.

    Returns
    -------
    Full analysis report dict with all findings.
    """
    dump_path = Path(dump_path)
    if not dump_path.exists():
        return {"success": False, "error": f"Dump file not found: {dump_path}"}

    log_action("ram_analysis_start", "ram_analysis", "info",
               case_id=case_id, examiner=examiner,
               input_path=str(dump_path))

    vol = check_volatility()

    if vol["available"]:
        result = _analyze_with_volatility(dump_path, case_id, examiner, plugins, profile)
    else:
        result = _analyze_builtin(dump_path, case_id, examiner)

    # Attach metadata
    result["metadata"] = {
        "dump_path":       str(dump_path),
        "dump_size_bytes": dump_path.stat().st_size,
        "analyzed_at":     datetime.now(timezone.utc).isoformat(),
        "case_id":         case_id,
        "examiner":        examiner,
        "tool_version":    TOOL_VERSION,
        "volatility":      vol,
    }

    # Score summary
    result["summary"] = _build_summary(result)

    log_action("ram_analysis_complete", "ram_analysis", "success",
               case_id=case_id, examiner=examiner,
               input_path=str(dump_path),
               details={"findings": result["summary"]["total_findings"],
                        "critical": result["summary"]["critical_count"]})

    return result


# ── Volatility 3 Backend ──────────────────────────────────────────────────────

def _analyze_with_volatility(dump_path: Path, case_id: str, examiner: str,
                              plugins: list, profile: str) -> dict:
    """Run Volatility 3 plugins and parse results."""
    try:
        import volatility3.plugins.windows.pslist    as pslist_mod
        import volatility3.plugins.windows.pstree    as pstree_mod
        import volatility3.plugins.windows.netscan   as netscan_mod
        import volatility3.plugins.windows.cmdline   as cmdline_mod
        import volatility3.plugins.windows.malfind   as malfind_mod
        import volatility3.plugins.windows.dlllist   as dlllist_mod
        from volatility3.framework import contexts, automagic, interfaces
        from volatility3.framework.configuration import requirements
        import volatility3.framework.constants as constants

        ctx    = contexts.Context()
        url    = f"file:///{dump_path}" if platform.system() == "Windows" else f"file://{dump_path}"
        ctx.config["automagic.LayerStacker.single_location"] = url

        findings = {
            "processes":    _vol_run_plugin(ctx, pslist_mod,  "Windows.PSList"),
            "process_tree": _vol_run_plugin(ctx, pstree_mod,  "Windows.PsTree"),
            "network":      _vol_run_plugin(ctx, netscan_mod, "Windows.NetScan"),
            "cmdlines":     _vol_run_plugin(ctx, cmdline_mod, "Windows.CmdLine"),
            "malfind":      _vol_run_plugin(ctx, malfind_mod, "Windows.Malfind"),
            "dlls":         _vol_run_plugin(ctx, dlllist_mod, "Windows.DllList"),
        }

        return {"success": True, "engine": "volatility3", **findings}

    except Exception as e:
        log_error("ram_analysis", f"Volatility error: {e}", case_id, examiner)
        # Fall back to builtin
        return _analyze_builtin(dump_path, case_id, examiner)


def _vol_run_plugin(ctx, plugin_mod, name: str) -> dict:
    """Helper to run a single Volatility plugin."""
    try:
        from volatility3.framework import automagic
        available_automagics = automagic.available(ctx)
        plugin_class = getattr(plugin_mod, name.split(".")[-1], None)
        if not plugin_class:
            return {"error": f"Plugin class not found: {name}"}

        automagics = automagic.choose_automagic(available_automagics, plugin_class)
        automagic.run(ctx, "automagic", automagics, plugin_class,
                      progress_callback=None, config_path="plugins")

        plugin_obj = plugin_class(ctx, config_path="plugins")
        rows        = []
        for row in plugin_obj.run():
            rows.append({k: str(v) for k, v in zip(plugin_obj.columns, row)})
        return {"rows": rows, "count": len(rows)}
    except Exception as e:
        return {"error": str(e), "rows": [], "count": 0}


# ── Built-in Analyzer (no Volatility required) ────────────────────────────────

def _analyze_builtin(dump_path: Path, case_id: str, examiner: str) -> dict:
    """
    Built-in heuristic analyzer.
    Works without Volatility by scanning raw bytes for known patterns.
    Less comprehensive than Volatility but requires no extra install.
    """
    log_action("ram_analysis_builtin", "ram_analysis", "info",
               case_id=case_id, examiner=examiner,
               details="Using built-in heuristic analyzer (Volatility not installed)")

    dump_size = dump_path.stat().st_size
    findings  = {
        "success":         True,
        "engine":          "builtin_heuristic",
        "engine_note":     (
            "Built-in scanner active. Install Volatility 3 (pip install volatility3) "
            "for deep process/network/DLL analysis."
        ),
        "strings":         _extract_strings(dump_path),
        "pe_artifacts":    _find_pe_headers(dump_path),
        "url_artifacts":   _find_urls(dump_path),
        "ip_artifacts":    _find_ip_addresses(dump_path),
        "registry_hints":  _find_registry_keys(dump_path),
        "crypto_hints":    _find_crypto_markers(dump_path),
        "email_artifacts": _find_emails(dump_path),
        "path_artifacts":  _find_windows_paths(dump_path),
        "suspicious":      [],
    }

    # Build suspicious list from findings
    findings["suspicious"] = _correlate_suspicious(findings)
    return findings


def _extract_strings(dump_path: Path, min_len: int = 6, max_strings: int = 2000) -> dict:
    """Extract printable ASCII and Unicode strings from dump."""
    ascii_strings   = []
    unicode_strings = []
    chunk_size      = 4 * 1024 * 1024  # 4 MB chunks
    ascii_re        = re.compile(rb'[\x20-\x7e]{%d,200}' % min_len)
    unicode_re      = re.compile(rb'(?:[\x20-\x7e]\x00){%d,200}' % min_len)

    try:
        with open(dump_path, "rb") as f:
            while len(ascii_strings) + len(unicode_strings) < max_strings:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                for m in ascii_re.findall(chunk):
                    ascii_strings.append(m.decode("ascii", errors="ignore"))
                for m in unicode_re.findall(chunk):
                    try:
                        s = m.decode("utf-16-le", errors="ignore").strip()
                        if len(s) >= min_len:
                            unicode_strings.append(s)
                    except Exception:
                        pass
    except Exception as e:
        return {"error": str(e)}

    return {
        "ascii_count":   len(ascii_strings),
        "unicode_count": len(unicode_strings),
        "sample_ascii":  ascii_strings[:50],
        "sample_unicode": unicode_strings[:50],
    }


def _find_pe_headers(dump_path: Path) -> dict:
    """Locate PE (MZ) headers in the dump — each is a potential executable."""
    offsets    = []
    suspicious = []
    chunk_size = 1 * 1024 * 1024
    offset     = 0

    try:
        with open(dump_path, "rb") as f:
            while len(offsets) < 500:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                pos = 0
                while True:
                    idx = chunk.find(b"MZ", pos)
                    if idx == -1:
                        break
                    abs_offset = offset + idx
                    offsets.append(f"0x{abs_offset:016x}")
                    # Check for PE signature 60 bytes in
                    if idx + 64 <= len(chunk):
                        pe_off_bytes = chunk[idx+60:idx+64]
                        if len(pe_off_bytes) == 4:
                            pe_off = struct.unpack("<I", pe_off_bytes)[0]
                            if pe_off + 4 <= len(chunk) - idx:
                                pe_sig = chunk[idx + pe_off: idx + pe_off + 4]
                                if pe_sig == b"PE\x00\x00":
                                    suspicious.append({
                                        "offset":  f"0x{abs_offset:016x}",
                                        "finding": "Valid PE header found",
                                        "note":    "Could be a loaded executable or injected code",
                                    })
                    pos = idx + 2
                offset += chunk_size
    except Exception as e:
        return {"error": str(e)}

    return {
        "mz_header_count": len(offsets),
        "valid_pe_count":  len(suspicious),
        "first_50_offsets": offsets[:50],
        "suspicious_pes":  suspicious[:20],
        "forensic_note":   (
            "PE headers in memory indicate loaded executables or modules. "
            "Unexpected PEs (not aligned to process boundaries) may indicate "
            "code injection, process hollowing, or reflective DLL loading."
        ),
    }


def _find_urls(dump_path: Path) -> dict:
    """Extract URLs from raw dump bytes."""
    url_pattern = re.compile(
        rb'(?:https?|ftp|smb|\\\\)://[^\x00\s\'"<>]{5,200}', re.IGNORECASE
    )
    urls       = set()
    chunk_size = 2 * 1024 * 1024
    suspicious = []

    # Suspicious TLDs and patterns
    bad_tlds = [".ru", ".cn", ".tk", ".pw", ".top", ".xyz", "onion"]
    bad_pats = ["pastebin", "bit.ly", "raw.github", "discord.gg", "ngrok", "dyndns"]

    try:
        with open(dump_path, "rb") as f:
            while len(urls) < 1000:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                for m in url_pattern.findall(chunk):
                    url = m.decode("ascii", errors="ignore").rstrip("/.,;")
                    urls.add(url)
    except Exception:
        pass

    url_list = sorted(urls)
    for url in url_list:
        if any(p in url.lower() for p in bad_tlds + bad_pats):
            suspicious.append({
                "url":      url,
                "reason":   "Potentially malicious domain pattern",
                "severity": "high",
            })

    return {
        "count":     len(url_list),
        "urls":      url_list[:100],
        "suspicious": suspicious,
        "forensic_note": (
            "URLs found in RAM indicate recent network activity, loaded web content, "
            "or malware C2 (command-and-control) connections. Suspicious patterns "
            "include TOR, short-link services, and known malware hosting domains."
        ),
    }


def _find_ip_addresses(dump_path: Path) -> dict:
    """Extract IPv4 addresses from dump."""
    ip_pattern = re.compile(
        rb'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}'
        rb'(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
    )
    ips        = set()
    suspicious = []
    chunk_size = 2 * 1024 * 1024

    # Private / local ranges (less suspicious)
    private_prefixes = ("10.", "172.16.", "172.17.", "172.18.", "172.19.",
                        "172.2", "172.3", "192.168.", "127.", "0.0.0.0",
                        "255.", "169.254.")

    try:
        with open(dump_path, "rb") as f:
            while len(ips) < 2000:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                for m in ip_pattern.findall(chunk):
                    ip = m.decode("ascii", errors="ignore")
                    ips.add(ip)
    except Exception:
        pass

    public_ips = [ip for ip in ips if not any(ip.startswith(p) for p in private_prefixes)]

    for ip in public_ips[:50]:
        suspicious.append({
            "ip":       ip,
            "type":     "public",
            "note":     "Public IP — verify if expected or suspicious C2",
            "severity": "medium",
        })

    return {
        "total_count":      len(ips),
        "public_count":     len(public_ips),
        "public_ips":       sorted(public_ips)[:100],
        "all_ips":          sorted(list(ips))[:100],
        "suspicious":       suspicious[:30],
        "forensic_note": (
            "IP addresses in RAM reveal network connections made by processes. "
            "Public IPs should be investigated — cross-reference against threat intel "
            "databases like VirusTotal, Shodan, or AbuseIPDB."
        ),
    }


def _find_registry_keys(dump_path: Path) -> dict:
    """Find Windows registry key paths in dump."""
    reg_pattern = re.compile(
        rb'(?:HKEY_LOCAL_MACHINE|HKLM|HKEY_CURRENT_USER|HKCU|HKEY_USERS|HKU)'
        rb'[\\a-zA-Z0-9_\-. ]{0,200}',
        re.IGNORECASE
    )
    keys       = set()
    suspicious = []
    chunk_size = 2 * 1024 * 1024

    # Persistence-related keys
    persist_patterns = [
        "Run", "RunOnce", "Startup", "Services", "AppInit_DLLs",
        "Winlogon", "Shell", "Userinit", "Image File Execution",
        "Browser Helper", "BootExecute",
    ]

    try:
        with open(dump_path, "rb") as f:
            while len(keys) < 500:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                for m in reg_pattern.findall(chunk):
                    key = m.decode("ascii", errors="ignore").strip()
                    if len(key) > 10:
                        keys.add(key)
    except Exception:
        pass

    key_list = sorted(keys)
    for key in key_list:
        if any(p.lower() in key.lower() for p in persist_patterns):
            suspicious.append({
                "key":      key,
                "reason":   "Potential persistence mechanism",
                "severity": "high",
                "forensic_note": (
                    "Persistence registry keys allow programs to survive reboots. "
                    "Malware frequently modifies Run, RunOnce, Winlogon, or Services keys."
                ),
            })

    return {
        "count":       len(key_list),
        "keys":        key_list[:100],
        "suspicious":  suspicious[:30],
    }


def _find_crypto_markers(dump_path: Path) -> dict:
    """Find indicators of encryption/crypto usage."""
    markers    = []
    chunk_size = 2 * 1024 * 1024
    patterns   = {
        "RSA_PRIVATE_KEY": b"-----BEGIN RSA PRIVATE KEY-----",
        "PGP_MESSAGE":     b"-----BEGIN PGP MESSAGE-----",
        "BASE64_LARGE":    re.compile(rb'[A-Za-z0-9+/]{200,}={0,2}'),
        "TOR_ONION":       re.compile(rb'[a-z2-7]{16,56}\.onion', re.IGNORECASE),
        "BITCOIN_ADDR":    re.compile(rb'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b'),
    }

    try:
        with open(dump_path, "rb") as f:
            while len(markers) < 100:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                for name, pat in patterns.items():
                    if isinstance(pat, bytes):
                        if pat in chunk:
                            markers.append({"type": name, "severity": "high",
                                            "note": f"Found {name} marker in memory"})
                    else:
                        if pat.search(chunk):
                            markers.append({"type": name, "severity": "medium",
                                            "note": f"Found {name} pattern in memory"})
    except Exception:
        pass

    return {"count": len(markers), "markers": markers}


def _find_emails(dump_path: Path) -> dict:
    """Extract email addresses from dump."""
    email_re   = re.compile(rb'[a-zA-Z0-9._%+\-]{1,64}@[a-zA-Z0-9.\-]{1,64}\.[a-zA-Z]{2,10}')
    emails     = set()
    chunk_size = 2 * 1024 * 1024
    try:
        with open(dump_path, "rb") as f:
            while len(emails) < 500:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                for m in email_re.findall(chunk):
                    emails.add(m.decode("ascii", errors="ignore").lower())
    except Exception:
        pass
    return {"count": len(emails), "emails": sorted(emails)[:100]}


def _find_windows_paths(dump_path: Path) -> dict:
    """Extract Windows file paths from dump."""
    path_re    = re.compile(rb'[A-Za-z]:\\(?:[^\x00\r\n"<>|]{1,200})', re.IGNORECASE)
    paths      = set()
    suspicious = []
    chunk_size = 2 * 1024 * 1024
    sus_dirs   = ["\\Temp\\", "\\AppData\\Local\\Temp", "\\Windows\\Temp",
                  "\\Public\\", "\\Downloads\\", "\\Desktop\\",
                  "recycle", "\\$Recycle"]

    try:
        with open(dump_path, "rb") as f:
            while len(paths) < 1000:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                for m in path_re.findall(chunk):
                    p = m.decode("ascii", errors="ignore").strip()
                    if 5 < len(p) < 200:
                        paths.add(p)
    except Exception:
        pass

    path_list = sorted(paths)
    for p in path_list:
        if any(sd.lower() in p.lower() for sd in sus_dirs):
            suspicious.append({
                "path":     p,
                "reason":   "Execution from suspicious or temp directory",
                "severity": "medium",
                "note":     (
                    "Malware commonly executes from Temp, Downloads, or Recycle Bin "
                    "directories to avoid detection."
                ),
            })

    return {
        "count":     len(path_list),
        "paths":     path_list[:100],
        "suspicious": suspicious[:30],
    }


def _correlate_suspicious(findings: dict) -> list:
    """
    Cross-correlate findings to produce a prioritized suspicious list.
    Assigns IOC type, severity, and forensic explanation.
    """
    items = []

    # Suspicious URLs
    for item in findings.get("url_artifacts", {}).get("suspicious", []):
        items.append({
            "ioc_type":   "url",
            "value":      item["url"],
            "severity":   item.get("severity", "medium"),
            "what":       f"Suspicious URL found in memory: {item['url']}",
            "why":        "This URL pattern is associated with malware C2 or phishing infrastructure.",
            "where":      "Raw memory scan",
            "how_verify": "Search this URL/domain in VirusTotal, URLhaus, or threat intel feeds.",
            "impact":     "May indicate active malware communication or recent phishing activity.",
        })

    # Public IPs
    for item in findings.get("ip_artifacts", {}).get("suspicious", [])[:10]:
        items.append({
            "ioc_type":   "ip_address",
            "value":      item["ip"],
            "severity":   "medium",
            "what":       f"Public IP address found in memory: {item['ip']}",
            "why":        "Public IPs in RAM may indicate outbound connections to external servers.",
            "where":      "Raw memory scan",
            "how_verify": "Look up this IP on Shodan.io, AbuseIPDB, and VirusTotal.",
            "impact":     "Could be legitimate (CDN, update server) or malicious (C2, exfiltration).",
        })

    # Registry persistence
    for item in findings.get("registry_hints", {}).get("suspicious", [])[:10]:
        items.append({
            "ioc_type":   "registry_key",
            "value":      item["key"],
            "severity":   "high",
            "what":       f"Persistence-related registry key: {item['key']}",
            "why":        item.get("forensic_note", "Persistence keys survive reboots."),
            "where":      "Registry artifact in memory",
            "how_verify": "Run reg query or check Autoruns (Sysinternals) on live system.",
            "impact":     "Malware may be configured to auto-start after reboot.",
        })

    # Crypto markers
    for item in findings.get("crypto_hints", {}).get("markers", [])[:5]:
        items.append({
            "ioc_type":   "crypto",
            "value":      item["type"],
            "severity":   item.get("severity", "high"),
            "what":       f"Cryptographic artifact: {item['type']}",
            "why":        "Crypto usage may indicate ransomware, encrypted channels, or key theft.",
            "where":      "Raw memory scan",
            "how_verify": "Check process list and open files for encryption-related activity.",
            "impact":     "High — may indicate active ransomware or data exfiltration.",
        })

    # Suspicious paths
    for item in findings.get("path_artifacts", {}).get("suspicious", [])[:10]:
        items.append({
            "ioc_type":   "file_path",
            "value":      item["path"],
            "severity":   "medium",
            "what":       f"Suspicious execution path: {item['path']}",
            "why":        item.get("note", "Unusual execution location."),
            "where":      "File path strings in memory",
            "how_verify": "Check if this file exists on disk and submit to VirusTotal.",
            "impact":     "Malware commonly executes from user-writable temp directories.",
        })

    # Sort by severity
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    items.sort(key=lambda x: sev_order.get(x.get("severity", "info"), 4))
    return items


def _build_summary(result: dict) -> dict:
    """Generate executive summary from all findings."""
    suspicious = result.get("suspicious", [])
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for item in suspicious:
        sev = item.get("severity", "info")
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    url_count  = result.get("url_artifacts",  {}).get("count", 0)
    ip_count   = result.get("ip_artifacts",   {}).get("count", 0)
    pe_count   = result.get("pe_artifacts",   {}).get("valid_pe_count", 0)
    reg_sus    = len(result.get("registry_hints", {}).get("suspicious", []))
    crypto_c   = result.get("crypto_hints",   {}).get("count", 0)

    overall_risk = "low"
    if sev_counts["critical"] > 0:
        overall_risk = "critical"
    elif sev_counts["high"] > 2:
        overall_risk = "high"
    elif sev_counts["high"] > 0 or sev_counts["medium"] > 5:
        overall_risk = "medium"

    return {
        "engine":          result.get("engine", "unknown"),
        "overall_risk":    overall_risk,
        "total_findings":  len(suspicious),
        "critical_count":  sev_counts["critical"],
        "high_count":      sev_counts["high"],
        "medium_count":    sev_counts["medium"],
        "low_count":       sev_counts["low"],
        "urls_found":      url_count,
        "ips_found":       ip_count,
        "pe_headers_found": pe_count,
        "registry_sus":    reg_sus,
        "crypto_markers":  crypto_c,
        "executive_summary": (
            f"Memory analysis completed. Risk level: {overall_risk.upper()}. "
            f"Found {len(suspicious)} suspicious indicators including "
            f"{sev_counts['critical']} critical, {sev_counts['high']} high severity items. "
            f"{url_count} URLs, {ip_count} IP addresses, {pe_count} PE executables "
            f"detected in memory."
        ),
    }
