# DFIR Toolkit — User Guide

## Quick Start

1. Install: `install.bat`
2. Launch: `start.bat`
3. Accept the legal notice
4. Create a case (click **+ New Case**)
5. Use modules from the sidebar

---

## Core Concepts

### Cases
Every investigation starts with a **Case**. All evidence, analysis results, and reports
are tied to a case. Cases are stored in the SQLite database and evidence files
are saved under `evidence/<CASE_ID>/`.

### Chain of Custody
Every action is logged to the tamper-evident **Audit Log** with:
- Timestamp (UTC)
- Examiner name
- Module used
- Input/output paths
- SHA256/MD5 hashes

### Read-Only Principle
**Source evidence is NEVER modified.** All analysis is strictly read-only.
All output goes to a separate folder under `evidence/<CASE_ID>/`.

---

## Module Guide

### 🧠 RAM Capture
**Purpose:** Acquire a forensic copy of live system memory.

**Before you start:**
- Confirm you have written authorization
- Run as Administrator (Windows) or root (Linux)
- A write-blocker is not needed for RAM (only for disk)
- Check the Pre-Capture Checklist in the module

**Tools required (place in `backend/modules/ram_capture/tools/`):**
- Windows: `winpmem.exe` from https://github.com/Velocidex/WinPmem/releases
- Linux: `avml` from https://github.com/microsoft/avml/releases

**What it does:**
1. Checks admin privileges
2. Acquires full RAM to a `.raw` dump file
3. Computes SHA256 + MD5 hashes
4. Registers as evidence with chain-of-custody metadata
5. Saves `.meta.json` alongside the dump

**CLI equivalent:**
```batch
python cli/cli.py ram-capture --case A1B2C3D4 --examiner "J. Smith"
```

---

### 🔬 RAM Analysis
**Purpose:** Analyze memory dumps for malware, IOCs, network connections, artifacts.

**Engines:**
- **Volatility 3** (recommended): Install with `pip install volatility3`
- **Built-in heuristic**: Works without Volatility — scans for URLs, IPs, PE headers,
  registry keys, crypto markers, credentials

**What it finds:**
- Suspicious URLs (C2, phishing infrastructure)
- Public IP addresses
- PE executables in memory (potential injection)
- Registry persistence keys
- Cryptocurrency/encryption markers
- Credential artifacts
- Windows file paths (malware execution locations)

**CLI equivalent:**
```batch
python cli/cli.py analyze-ram --dump evidence/A1B2/ram_captures/dump.raw --json
```

---

### 💽 Disk Imaging
**Purpose:** Create forensic bit-for-bit copies of disks/partitions.

**CRITICAL:** Attach a write-blocker before connecting source media.

**Format:** RAW/DD (default) — E01 requires libewf (`pip install pyewf`)

**What it records:**
- Source device path, size, model
- Pre-acquisition source hash (prefix sample)
- SHA256 + MD5 of completed image
- Bad sector log
- Chain of custody metadata in `.meta.json`

**CLI equivalent:**
```batch
python cli/cli.py disk-image --source \\.\PhysicalDrive1 --case A1B2C3D4 --examiner "J. Smith"
```

---

### 🔍 Disk Analysis
**Purpose:** Examine disk images for forensic artifacts.

**What it finds:**
- Partition table (MBR/GPT) with forensic notes
- Browser artifacts (History, Cookies, Login Data, etc.)
- Registry persistence keys
- Prefetch entries (program execution evidence)
- Event log files (EVTX)
- Recycle Bin artifacts ($I/$R files)
- USB device history (USBSTOR)
- LOLBaS commands (PowerShell, certutil, mshta, etc.)
- URLs, IP addresses, email addresses
- Credential hints (hashes, tokens, passwords)

---

### 🗄️ File System Analysis
**Purpose:** Deep parsing of NTFS, EXT4, FAT32/exFAT structures.

**NTFS analysis:**
- Boot sector (bytes per sector, cluster size, MFT offset)
- MFT record count
- Alternate Data Stream (ADS) detection
- Anomaly detection (timestamp manipulation indicators)

**EXT4 analysis:**
- Superblock (volume name, inode count, block size)
- Mount history (mount count, last mount time)
- Last write timestamp

**FAT analysis:**
- Boot sector parameters
- Deleted directory entry count

---

### ♻️ Data Recovery
**Purpose:** Recover deleted files from disk images.

**Methods:**
- **NTFS:** Scan MFT for deleted records (flag bit 0 = 0). Extracts resident data.
- **FAT32:** Scan for 0xE5-marked directory entries (deleted file marker).
- **EXT4:** Scan inode table for entries with non-zero dtime (deletion timestamp).

**Recoverability levels:**
- `good` — File data extracted successfully
- `partial` — Metadata found, data may be partially overwritten
- `unknown` — Header found, data not available

---

### 🪄 Data Carving
**Purpose:** Signature-based file recovery from raw bytes — no file system needed.

**How it works:**
1. Scans every byte of the image for file header signatures (magic bytes)
2. When found, extracts data up to the file trailer (if known) or estimated max size
3. Saves with confidence rating: HIGH (header+footer), MEDIUM (header only)
4. Hashes every carved file
5. Flags suspicious files (executables with network strings, databases with credentials)

**Supported types (24+):** JPG, PNG, GIF, PDF, ZIP, RAR, 7z, DOC/XLS/PPT (OLE2),
DOCX/XLSX/PPTX (ZIP), EXE/DLL, MP4, WAV, SQLite, EVTX, PST, BMP, XML + custom

**Add custom signature:**
- Via UI: Settings → Data Carving (coming)
- Via API: `POST /api/data_carving/signatures/custom`
- Via code: `add_custom_signature("mytype", "DEADBEEF", ".tst", "My file")`

---

### 📊 Reports
**Purpose:** Generate professional HTML and PDF reports.

**Report sections:**
1. Cover page with case metadata
2. Executive summary with risk level
3. Evidence inventory + SHA256 hashes
4. Suspicious indicators (IOCs)
5. Audit log (chain of custody)

**CLI equivalent:**
```batch
python cli/cli.py report --case A1B2C3D4 --examiner "J. Smith" --formats html,pdf
```

---

### 🤖 AI Analysis
**Purpose:** AI-assisted artifact summarization and investigation guidance.

**Important limitations:**
- AI only summarizes provided artifacts — it never invents evidence
- All AI conclusions must be independently verified
- AI output is clearly labeled in reports

**Supported backends:**
- OpenAI (GPT-4o): Set API key in Settings
- Anthropic (Claude): Set API key in Settings
- Local (Ollama): Install Ollama, configure URL in Settings

**Analysis types:**
- Custom forensic query
- RAM findings summary
- Disk findings summary
- Executive report summary
- Investigation question generation

---

## CLI Reference

```
python cli/cli.py <command> [options]

Commands:
  version          Show version
  cases            List all cases
  new-case         Create new case
  case-info        Show case details
  hash             Hash a file
  verify           Verify file hash
  ram-check        Pre-capture check
  ram-capture      Capture live RAM
  disk-list        List physical disks
  disk-image       Create disk image
  analyze-ram      Analyze RAM dump
  carve            Carve files from image
  carve-sigs       List carving signatures
  recover          Recover deleted files
  fs-analyze       Analyze file system
  report           Generate report
  audit            View audit log
```

---

## Evidence Folder Structure

```
evidence/
└── <CASE_ID>/
    ├── ram_captures/
    │   ├── ram_dump_<ID>_<TIMESTAMP>.raw
    │   └── ram_dump_<ID>_<TIMESTAMP>.meta.json
    ├── disk_images/
    │   ├── disk_<ID>_<DEVICE>_<TIMESTAMP>.raw
    │   └── disk_<ID>_<DEVICE>_<TIMESTAMP>.meta.json
    ├── recovered_files/
    │   └── 00001_filename.ext
    └── carved_files/
        ├── image/
        ├── document/
        ├── executable/
        └── database/

reports/
└── <CASE_ID>/
    ├── report_<ID>_<TIMESTAMP>.html
    └── report_<ID>_<TIMESTAMP>.pdf

logs/
└── audit_<DATE>.log
```

---

## Troubleshooting

| Problem | Solution |
|---------|----------|
| Backend fails to start | Run `python -m uvicorn backend.main:app` manually to see errors |
| RAM capture fails — permission denied | Run as Administrator / sudo |
| No capture tool found | Download WinPmem to `backend/modules/ram_capture/tools/` |
| PDF report fails | Install weasyprint: `pip install weasyprint` |
| Volatility not found | `pip install volatility3` |
| AI disabled | Go to Settings → AI Analysis Mode |
| Disk not listed | Run as Administrator for full disk enumeration |
