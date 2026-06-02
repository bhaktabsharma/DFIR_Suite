#!/usr/bin/env python3
"""
DFIR Toolkit - Command Line Interface
Full CLI for all forensic modules — use without the GUI.

Usage:
  python cli/cli.py <command> [options]
  python cli/cli.py --help

Examples:
  python cli/cli.py version
  python cli/cli.py cases
  python cli/cli.py new-case --name "IR-2025-001" --examiner "J. Smith"
  python cli/cli.py hash --file /path/to/evidence.raw
  python cli/cli.py ram-check
  python cli/cli.py disk-list
  python cli/cli.py carve-sigs
  python cli/cli.py audit --case A1B2C3D4
"""
import argparse, sys, os, json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from backend.config       import TOOL_NAME, TOOL_VERSION, TOOL_STAGE
from backend.core.database import init_db
from backend.core.evidence_manager import (
    create_case, get_case, list_cases, register_evidence,
    list_evidence, get_case_stats
)
from backend.core.hash_manager import hash_file, verify_file
from backend.core.audit_logger import get_audit_log, log_action

CYAN  = "\033[96m"
GREEN = "\033[92m"
WARN  = "\033[93m"
RED   = "\033[91m"
DIM   = "\033[2m"
BOLD  = "\033[1m"
RESET = "\033[0m"
USE_COLOR = sys.stdout.isatty()

def c(color, text): return f"{color}{text}{RESET}" if USE_COLOR else text
def ok(msg):   print(c(GREEN, "  ✓ " + msg))
def warn(msg): print(c(WARN,  "  ⚠ " + msg))
def err(msg):  print(c(RED,   "  ✗ " + msg))
def header(title): print(f"\n{c(CYAN, BOLD+'─'*55)}\n  {c(BOLD, title)}\n{c(CYAN,'─'*55)}")
def row(label, value, width=22): print(f"  {c(DIM, label.ljust(width))} {value}")


# ── version ───────────────────────────────────────────────────────────────────
def cmd_version(args):
    header("DFIR Toolkit")
    row("Name",    TOOL_NAME)
    row("Version", TOOL_VERSION)
    row("Stage",   TOOL_STAGE)
    row("Python",  sys.version.split()[0])
    print()


# ── cases ─────────────────────────────────────────────────────────────────────
def cmd_cases(args):
    init_db()
    cases = list_cases(args.status)
    header(f"Cases ({len(cases)} found)")
    if not cases:
        warn("No cases found.  Use 'new-case' to create one.")
        return
    print(f"  {'ID':<10} {'Name':<28} {'Examiner':<18} {'Status':<10} {'Created'}")
    print(f"  {'─'*10} {'─'*28} {'─'*18} {'─'*10} {'─'*20}")
    for c_ in cases:
        st_color = GREEN if c_['status']=='active' else DIM
        print(f"  {c(CYAN,c_['id']):<10+len(CYAN)+len(RESET)} "
              f"{c_['name'][:26]:<28} {c_['examiner'][:16]:<18} "
              f"{c(st_color,c_['status']):<10+len(st_color)+len(RESET)} "
              f"{c_['created_at'][:19]}")
    print()


# ── new-case ──────────────────────────────────────────────────────────────────
def cmd_new_case(args):
    init_db()
    case = create_case(
        name        = args.name,
        examiner    = args.examiner,
        description = args.description or "",
        case_number = args.case_number or "",
        client      = args.client or "",
    )
    header("Case Created")
    row("Case ID",     c(CYAN, case['id']))
    row("Name",        case['name'])
    row("Examiner",    case['examiner'])
    row("Case Number", case.get('case_number') or "—")
    row("Evidence Dir",f"evidence/{case['id']}/")
    ok(f"Case [{case['id']}] ready. Use this ID with other commands.")
    print()


# ── case-info ─────────────────────────────────────────────────────────────────
def cmd_case_info(args):
    init_db()
    case = get_case(args.case_id)
    if not case:
        err(f"Case '{args.case_id}' not found.")
        return
    stats = get_case_stats(args.case_id)
    evidence = list_evidence(args.case_id)
    header(f"Case: {case['name']}")
    row("Case ID",      c(CYAN, case['id']))
    row("Examiner",     case['examiner'])
    row("Case Number",  case.get('case_number') or "—")
    row("Client",       case.get('client') or "—")
    row("Status",       c(GREEN if case['status']=='active' else DIM, case['status']))
    row("Created",      case['created_at'][:19])
    row("Description",  case.get('description') or "—")
    row("Evidence Items",str(stats['evidence_count']))
    row("Audit Entries",str(stats['log_count']))
    row("Total Size",   f"{stats['total_size']:,} bytes")
    if evidence:
        print(f"\n  {c(DIM,'Evidence Items:')}")
        for ev in evidence:
            print(f"    • {ev['name']} [{ev['type']}] — {ev['acquired_at'][:19]}")
    print()


# ── hash ──────────────────────────────────────────────────────────────────────
def cmd_hash(args):
    init_db()
    path = Path(args.file)
    if not path.exists():
        err(f"File not found: {args.file}"); return
    print(f"\n  Hashing: {c(CYAN, args.file)}")
    print(f"  Size:    {path.stat().st_size:,} bytes\n")
    result = hash_file(str(path), args.case_id, args.note or "cli_hash")
    header("Hash Results")
    row("SHA256", c(GREEN, result.sha256))
    row("MD5",    c(CYAN,  result.md5))
    row("Size",   f"{result.size:,} bytes")
    row("File",   result.file_path)
    row("Time",   result.computed_at[:19])
    ok("Hashes computed and saved to registry.")
    print()


# ── verify ────────────────────────────────────────────────────────────────────
def cmd_verify(args):
    init_db()
    print(f"\n  Verifying: {c(CYAN, args.file)}")
    result = verify_file(args.file, args.sha256)
    header("Hash Verification")
    row("Status",   c(GREEN,"✓ PASS") if result['verified'] else c(RED,"✗ FAIL — HASH MISMATCH"))
    row("Expected", args.sha256[:32]+"…")
    row("Actual",   result['actual_sha256'][:32]+"…")
    row("Match",    "YES" if result['verified'] else c(RED,"NO — Evidence may be corrupted!"))
    print()
    if not result['verified']:
        err("HASH MISMATCH — evidence integrity cannot be confirmed!")
        sys.exit(1)


# ── ram-check ─────────────────────────────────────────────────────────────────
def cmd_ram_check(args):
    from backend.modules.ram_capture.engine import check_admin, detect_capture_tools, get_memory_info
    header("RAM Capture Pre-flight Check")
    admin = check_admin()
    row("Admin/Root", c(GREEN,"YES") if admin['is_admin'] else c(RED,"NO — Required!"))
    row("OS", admin['os'])
    mem = get_memory_info()
    row("Total RAM",  f"{mem['total_gb']} GB")
    row("Available",  f"{mem['available_gb']} GB")
    row("Dump Est.",  f"~{mem['expected_dump_size_gb']} GB")
    row("Hostname",   mem['hostname'])
    tools = detect_capture_tools()
    print(f"\n  {c(DIM,'Capture Tools:')}")
    for name, t in tools.items():
        status = c(GREEN, "✓ Found") if t['available'] else c(DIM, "✗ Missing")
        print(f"    {status}  {name} — {t['description'][:60]}")
        if not t['available'] and t.get('url'):
            print(f"              Download: {t['url']}")
    print()


# ── ram-capture ───────────────────────────────────────────────────────────────
def cmd_ram_capture(args):
    from backend.modules.ram_capture.engine import capture_ram
    from backend.core.evidence_manager import get_case_folder
    init_db()
    case = get_case(args.case_id)
    if not case:
        err(f"Case '{args.case_id}' not found."); return

    header(f"RAM Capture — Case {args.case_id}")
    warn("LEGAL NOTICE: Only capture RAM from systems you own or have written authorization to examine.")
    confirm = input(f"\n  Confirm capture? (yes/no): ").strip().lower()
    if confirm != "yes":
        print("  Cancelled."); return

    output_dir = str(get_case_folder(args.case_id) / "ram_captures")
    print(f"\n  Tool:   {args.tool}")
    print(f"  Output: {output_dir}\n")

    def progress(p):
        pct = p.get('percent', 0)
        bar = "█" * int(pct / 5) + "░" * (20 - int(pct / 5))
        msg = p.get('message', '')[:50]
        print(f"\r  [{bar}] {pct:5.1f}%  {msg:<50}", end="", flush=True)

    result = capture_ram(output_dir, args.case_id, args.examiner, args.tool, args.notes or "", progress)
    print()

    if not result['success']:
        err(result.get('error', 'Unknown error')); return

    header("Capture Complete")
    row("Output",  result['output_path'])
    row("Size",    f"{result['size_gb']} GB")
    row("SHA256",  result['sha256'])
    row("MD5",     result['md5'])
    row("Tool",    result['tool_used'])
    ok("RAM dump acquired and registered as evidence.")
    print()


# ── disk-list ─────────────────────────────────────────────────────────────────
def cmd_disk_list(args):
    from backend.modules.disk_imaging.engine import list_physical_disks
    header("Physical Disks & Partitions")
    disks = list_physical_disks()
    if not disks:
        warn("No disks found. May require admin privileges."); return
    print(f"  {'Device':<25} {'Type':<12} {'Size':>10} {'FS':<10} {'Model'}")
    print(f"  {'─'*25} {'─'*12} {'─'*10} {'─'*10} {'─'*30}")
    for d in disks:
        size = f"{d.get('size_gb',0):.1f} GB" if d.get('size_gb') else d.get('size_human','—')
        print(f"  {c(CYAN,d.get('device','?')):<25+len(CYAN)+len(RESET)} "
              f"{d.get('type',''):<12} {size:>10} "
              f"{d.get('fstype',''):<10} {d.get('model','')[:28]}")
    print()


# ── disk-image ────────────────────────────────────────────────────────────────
def cmd_disk_image(args):
    from backend.modules.disk_imaging.engine import create_image
    from backend.core.evidence_manager import get_case_folder
    init_db()
    case = get_case(args.case_id)
    if not case:
        err(f"Case '{args.case_id}' not found."); return

    header(f"Disk Imaging — {args.source}")
    warn("WRITE-BLOCKER: Ensure a write-blocker is attached to the source device!")
    confirm = input(f"\n  Confirm imaging {args.source}? (yes/no): ").strip().lower()
    if confirm != "yes":
        print("  Cancelled."); return

    output_dir = str(get_case_folder(args.case_id) / "disk_images")

    def progress(p):
        pct = p.get('percent', 0)
        bar = "█" * int(pct / 5) + "░" * (20 - int(pct / 5))
        spd = p.get('speed_mbps', 0)
        bad = p.get('bad_sectors', 0)
        print(f"\r  [{bar}] {pct:5.1f}%  {spd} MB/s  bad:{bad}", end="", flush=True)

    result = create_image(args.source, output_dir, args.case_id, args.examiner,
                          args.format, "full", 524288, args.notes or "", progress)
    print()
    if not result['success']:
        err(result.get('error','Unknown')); return

    header("Imaging Complete")
    row("Image",    result['image_path'])
    row("Size",     f"{result['size_gb']} GB")
    row("SHA256",   result['sha256'])
    row("MD5",      result['md5'])
    row("Bad Sect.", str(result.get('bad_sectors',0)))
    ok("Disk image created and registered as evidence.")
    print()


# ── analyze-ram ───────────────────────────────────────────────────────────────
def cmd_analyze_ram(args):
    from backend.modules.ram_analysis.engine import analyze_dump
    init_db()
    if not Path(args.dump).exists():
        err(f"Dump file not found: {args.dump}"); return

    header(f"RAM Analysis — {Path(args.dump).name}")
    print(f"  Analyzing… this may take several minutes for large dumps.\n")

    result = analyze_dump(args.dump, args.case_id or "", args.examiner or "CLI", profile="auto")

    if not result.get('success'):
        err(result.get('error','Unknown')); return

    s = result.get('summary', {})
    row("Engine",       result.get('engine','builtin'))
    row("Risk Level",   c(RED if s.get('overall_risk')=='high' else WARN, s.get('overall_risk','unknown').upper()))
    row("Findings",     str(s.get('total_findings',0)))
    row("Critical",     c(RED,   str(s.get('critical_count',0))))
    row("High",         c(WARN,  str(s.get('high_count',0))))
    row("URLs",         str(s.get('urls_found',0)))
    row("Public IPs",   str(s.get('ips_found',0)))
    row("PE Headers",   str(s.get('pe_headers_found',0)))
    print(f"\n  {c(BOLD,'Executive Summary:')}")
    print(f"  {s.get('executive_summary','')}")

    if args.json:
        out = Path(args.dump).with_suffix('.analysis.json')
        out.write_text(json.dumps(result, indent=2, default=str))
        ok(f"Full results saved: {out}")
    print()


# ── carve ─────────────────────────────────────────────────────────────────────
def cmd_carve(args):
    from backend.modules.data_carving.engine import carve_image
    from backend.core.evidence_manager import get_case_folder
    init_db()
    if not Path(args.image).exists():
        err(f"Image not found: {args.image}"); return

    case_id    = args.case_id or "NOCASEID"
    output_dir = args.output or str(get_case_folder(case_id) / "carved_files")
    types      = args.types.split(",") if args.types else None

    header(f"Data Carving — {Path(args.image).name}")
    print(f"  Types:  {args.types or 'all'}")
    print(f"  Output: {output_dir}\n")

    def progress(p):
        pct   = p.get('percent',0)
        found = p.get('found',0)
        scanned = p.get('scanned_mb',0)
        bar = "█" * int(pct/5) + "░" * (20-int(pct/5))
        print(f"\r  [{bar}] {pct:5.1f}%  {found} files  {scanned} MB", end="", flush=True)

    result = carve_image(args.image, output_dir, case_id, args.examiner or "CLI",
                         types, 0, args.max_files or 10000, progress)
    print()
    if not result['success']:
        err(result.get('error','Unknown')); return

    header("Carving Complete")
    row("Files Found", str(result['carved_count']))
    row("Output Dir",  result['output_dir'])
    cats = result.get('by_category', {})
    print(f"\n  {c(DIM,'By Category:')}")
    for cat, cnt in sorted(cats.items(), key=lambda x:-x[1]):
        print(f"    {cat:<15} {cnt:>5} files")

    if args.json:
        out = Path(args.image).with_suffix('.carving.json')
        out.write_text(json.dumps(result, indent=2, default=str))
        ok(f"Full results saved: {out}")
    print()


# ── recover ───────────────────────────────────────────────────────────────────
def cmd_recover(args):
    from backend.modules.data_recovery.engine import auto_recover
    from backend.core.evidence_manager import get_case_folder
    init_db()
    if not Path(args.image).exists():
        err(f"Image not found: {args.image}"); return

    case_id    = args.case_id or "NOCASEID"
    output_dir = args.output or str(get_case_folder(case_id) / "recovered_files")

    header(f"Data Recovery — {Path(args.image).name}")

    def progress(p):
        pct   = p.get('percent',0)
        found = p.get('found',0)
        bar = "█" * int(pct/5) + "░" * (20-int(pct/5))
        print(f"\r  [{bar}] {pct:5.1f}%  {found} files recovered", end="", flush=True)

    result = auto_recover(args.image, output_dir, case_id, args.examiner or "CLI", 0, progress)
    print()
    if not result.get('success'):
        if result.get('suggestion'):
            warn(result.get('suggestion',''))
        err(result.get('error','Unknown')); return

    header("Recovery Complete")
    row("Method",    result.get('method','unknown'))
    row("Recovered", str(result.get('recovered_count',0)))
    row("Output",    result.get('output_dir',''))
    ok(f"{result.get('recovered_count',0)} deleted files recovered.")
    print()


# ── report ────────────────────────────────────────────────────────────────────
def cmd_report(args):
    from backend.modules.reporting.engine import generate_report
    init_db()
    case = get_case(args.case_id)
    if not case:
        err(f"Case '{args.case_id}' not found."); return

    header(f"Generating Report — {case['name']}")
    formats = args.formats.split(",") if args.formats else ["html"]
    result  = generate_report(args.case_id, args.examiner or case['examiner'], formats)

    if not result['success']:
        err(result.get('error','Unknown')); return

    row("Generated",  result['generated_at'])
    row("Evidence",   str(result['evidence_count']))
    for fmt, info in result.get('outputs',{}).items():
        if isinstance(info, dict):
            ok(f"{fmt.upper()} report: {info.get('path','')}")
    print()


# ── audit ─────────────────────────────────────────────────────────────────────
def cmd_audit(args):
    init_db()
    entries = get_audit_log(case_id=args.case_id, module=args.module, limit=args.limit or 50)
    header(f"Audit Log ({len(entries)} entries)")
    if not entries:
        warn("No log entries found."); return
    print(f"  {'Time':<22} {'Module':<18} {'Action':<22} {'Status':<10} {'Examiner'}")
    print(f"  {'─'*22} {'─'*18} {'─'*22} {'─'*10} {'─'*20}")
    for e in entries:
        st = e['status']
        sc = GREEN if st=='success' else WARN if st=='warning' else RED if st=='error' else DIM
        print(f"  {e['timestamp'][:19]:<22} {e['module'][:16]:<18} "
              f"{e['action'][:20]:<22} {c(sc,st):<10+len(sc)+len(RESET)} "
              f"{e.get('examiner','')[:18]}")
    print()


# ── carve-sigs ────────────────────────────────────────────────────────────────
def cmd_carve_sigs(args):
    from backend.modules.data_carving.engine import get_all_signatures
    sigs = get_all_signatures()
    header(f"Supported File Signatures ({len(sigs)} types)")
    by_cat = {}
    for name, s in sigs.items():
        by_cat.setdefault(s['category'], []).append((name, s))
    for cat, items in sorted(by_cat.items()):
        print(f"\n  {c(CYAN, cat.upper())}")
        for name, s in items:
            footer_mark = "H+F" if s['has_footer'] else "H  "
            print(f"    {c(DIM, footer_mark)}  {name:<12} {s['desc']:<40} max:{s['max_size_mb']}MB")
    print()


# ── fs-analyze ────────────────────────────────────────────────────────────────
def cmd_fs_analyze(args):
    from backend.modules.filesystems.engine import analyze_filesystem
    init_db()
    if not Path(args.image).exists():
        err(f"Image not found: {args.image}"); return
    header(f"File System Analysis — {Path(args.image).name}")
    print("  Analyzing…\n")
    result = analyze_filesystem(args.image, args.offset or 0, args.case_id, args.examiner)
    if not result.get('success'):
        err(result.get('error','Unknown')); return
    row("FS Type",  result.get('fs_type','unknown'))
    row("FS Name",  result.get('fs_name',''))
    sb = result.get('superblock') or result.get('boot_sector') or {}
    for k, v in list(sb.items())[:10]:
        row(k, str(v))
    for a in result.get('anomalies', []):
        warn(f"{a.get('type','')}: {a.get('note','')}")
    print()


# ── Main Argument Parser ──────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        prog="dfir",
        description=f"{c(CYAN,BOLD+TOOL_NAME+RESET)} — {TOOL_VERSION}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python cli/cli.py version
  python cli/cli.py new-case --name "IR-2025-001" --examiner "J. Smith"
  python cli/cli.py cases
  python cli/cli.py hash --file evidence.raw --case A1B2C3D4
  python cli/cli.py verify --file evidence.raw --sha256 abc123...
  python cli/cli.py ram-check
  python cli/cli.py disk-list
  python cli/cli.py carve --image disk.raw --case A1B2C3D4 --types jpg,pdf,sqlite
  python cli/cli.py recover --image disk.raw --case A1B2C3D4
  python cli/cli.py report --case A1B2C3D4 --examiner "J. Smith"
  python cli/cli.py audit --case A1B2C3D4 --limit 100
"""
    )
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    sub.add_parser("version",    help="Show tool version info")
    sub.add_parser("ram-check",  help="Pre-flight RAM capture check")
    sub.add_parser("disk-list",  help="List physical disks and partitions")
    sub.add_parser("carve-sigs", help="List supported file carving signatures")

    p = sub.add_parser("cases",     help="List forensic cases")
    p.add_argument("--status", choices=["active","deleted"], help="Filter by status")

    p = sub.add_parser("new-case",  help="Create a new forensic case")
    p.add_argument("--name",        required=True)
    p.add_argument("--examiner",    required=True)
    p.add_argument("--description", default="")
    p.add_argument("--case-number", default="")
    p.add_argument("--client",      default="")

    p = sub.add_parser("case-info", help="Show case details and evidence")
    p.add_argument("case_id")

    p = sub.add_parser("hash",   help="Hash a file (SHA256 + MD5)")
    p.add_argument("--file",     required=True, dest="file")
    p.add_argument("--case-id",  default=None)
    p.add_argument("--note",     default="")

    p = sub.add_parser("verify", help="Verify file hash integrity")
    p.add_argument("--file",     required=True, dest="file")
    p.add_argument("--sha256",   required=True)

    p = sub.add_parser("ram-capture", help="Capture live RAM")
    p.add_argument("--case-id",  required=True)
    p.add_argument("--examiner", required=True)
    p.add_argument("--tool",     default="auto")
    p.add_argument("--notes",    default="")

    p = sub.add_parser("disk-image", help="Create forensic disk image")
    p.add_argument("--source",   required=True)
    p.add_argument("--case-id",  required=True)
    p.add_argument("--examiner", required=True)
    p.add_argument("--format",   default="raw", choices=["raw","e01"])
    p.add_argument("--notes",    default="")

    p = sub.add_parser("analyze-ram", help="Analyze a RAM dump")
    p.add_argument("--dump",     required=True)
    p.add_argument("--case-id",  default="")
    p.add_argument("--examiner", default="")
    p.add_argument("--json",     action="store_true", help="Save full results as JSON")

    p = sub.add_parser("carve",  help="Carve files from disk image")
    p.add_argument("--image",    required=True)
    p.add_argument("--case-id",  default="NOCASEID")
    p.add_argument("--examiner", default="CLI")
    p.add_argument("--types",    default=None, help="Comma-separated: jpg,pdf,sqlite,exe…")
    p.add_argument("--output",   default=None)
    p.add_argument("--max-files",type=int, default=10000)
    p.add_argument("--json",     action="store_true")

    p = sub.add_parser("recover", help="Recover deleted files from disk image")
    p.add_argument("--image",    required=True)
    p.add_argument("--case-id",  default="NOCASEID")
    p.add_argument("--examiner", default="CLI")
    p.add_argument("--output",   default=None)

    p = sub.add_parser("report", help="Generate HTML/PDF report")
    p.add_argument("--case-id",  required=True)
    p.add_argument("--examiner", default="")
    p.add_argument("--formats",  default="html", help="Comma-separated: html,pdf")

    p = sub.add_parser("audit",  help="View audit log")
    p.add_argument("--case-id",  default=None)
    p.add_argument("--module",   default=None)
    p.add_argument("--limit",    type=int, default=50)

    p = sub.add_parser("fs-analyze", help="Analyze file system in disk image")
    p.add_argument("--image",    required=True)
    p.add_argument("--offset",   type=int, default=0)
    p.add_argument("--case-id",  default=None)
    p.add_argument("--examiner", default=None)

    handlers = {
        "version":      cmd_version,
        "cases":        cmd_cases,
        "new-case":     cmd_new_case,
        "case-info":    cmd_case_info,
        "hash":         cmd_hash,
        "verify":       cmd_verify,
        "ram-check":    cmd_ram_check,
        "ram-capture":  cmd_ram_capture,
        "disk-list":    cmd_disk_list,
        "disk-image":   cmd_disk_image,
        "analyze-ram":  cmd_analyze_ram,
        "carve":        cmd_carve,
        "recover":      cmd_recover,
        "report":       cmd_report,
        "audit":        cmd_audit,
        "carve-sigs":   cmd_carve_sigs,
        "fs-analyze":   cmd_fs_analyze,
    }

    args = parser.parse_args()
    if args.command and args.command in handlers:
        handlers[args.command](args)
    else:
        print(f"\n  {c(CYAN,BOLD+TOOL_NAME)} {TOOL_VERSION} — {TOOL_STAGE}")
        print(f"  {c(DIM,'Digital Forensics All-in-One Suite')}\n")
        parser.print_help()

if __name__ == "__main__":
    main()
