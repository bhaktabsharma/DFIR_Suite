# DFIR Toolkit — Sample Case Workflow
## End-to-End Malware Incident Response

This walkthrough demonstrates a complete incident response investigation using all modules.

---

## Scenario
**Incident:** Suspicious activity on an employee workstation. IT reports unusual outbound
network connections and system slowdowns. Possible malware infection.

**Authorization:** Written authorization obtained from IT Director. Warrant on file.

---

## Step 1: Create the Case

**GUI:** Dashboard → "+ New Case"
```
Name:        Malware IR — Workstation WS-042
Examiner:    Jane Smith
Case Number: IR-2025-042
Client:      Acme Corp IT Security
Description: Suspicious outbound connections, possible malware infection
```

**CLI:**
```batch
python cli/cli.py new-case ^
  --name "Malware IR — Workstation WS-042" ^
  --examiner "Jane Smith" ^
  --case-number "IR-2025-042" ^
  --client "Acme Corp IT Security"
# → Case ID: A1B2C3D4
```

---

## Step 2: RAM Capture (Live System)

**IMPORTANT:** Capture RAM BEFORE powering down — volatile evidence is lost on shutdown.

**GUI:** RAM Capture → Pre-Capture Checklist → Start Capture

**CLI:**
```batch
python cli/cli.py ram-check
python cli/cli.py ram-capture --case A1B2C3D4 --examiner "Jane Smith"
```

**What you get:**
- `evidence/A1B2C3D4/ram_captures/ram_dump_A1B2C3D4_20250101_143022.raw`
- SHA256: `a3f8e2c1...` (recorded in case evidence)
- `.meta.json` with chain-of-custody metadata

---

## Step 3: Disk Imaging

Attach write-blocker, then image the target disk.

**GUI:** Disk Imaging → Select disk from list → Start Imaging

**CLI:**
```batch
python cli/cli.py disk-image ^
  --source \\.\PhysicalDrive0 ^
  --case A1B2C3D4 ^
  --examiner "Jane Smith" ^
  --notes "Write-blocker: Tableau T35u, S/N 12345"
```

**What you get:**
- `evidence/A1B2C3D4/disk_images/disk_A1B2C3D4_PhysicalDrive0_20250101_144500.raw`
- SHA256 + MD5 hashes recorded
- Metadata includes write-blocker information

---

## Step 4: RAM Analysis

**GUI:** RAM Analysis → Browse to dump → Full Analysis

**CLI:**
```batch
python cli/cli.py analyze-ram ^
  --dump evidence/A1B2C3D4/ram_captures/ram_dump_A1B2C3D4_20250101_143022.raw ^
  --case A1B2C3D4 ^
  --examiner "Jane Smith" ^
  --json
```

**Findings in this scenario:**
- 🚨 **CRITICAL:** C2 URL `https://malware-c2.ru/callback` found in memory
- 🔴 **HIGH:** Public IP `185.220.101.45` (known Tor exit node) in memory
- 🔴 **HIGH:** Registry persistence key: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\svchost32`
- 🟡 **MEDIUM:** PowerShell string found in memory
- 🟡 **MEDIUM:** Base64 encoded string (possible payload)

---

## Step 5: Disk Analysis

**GUI:** Disk Analysis → Load disk image → Full Analysis

**CLI:**
```batch
# First, check partition table
python cli/cli.py disk-list

# Full analysis via API (background job)
# Use GUI for real-time progress display
```

**Findings:**
- Browser artifact: `Login Data` (Chrome saved credentials)
- LOLBaS: `certutil.exe` — used to decode payload
- LOLBaS: `powershell` — execution traces
- Registry: `Run` key with unknown entry `svchost32`
- Prefetch: `CERTUTIL.EXE` and `POWERSHELL.EXE` — execution confirmed
- URL: `https://malware-c2.ru/callback` on disk
- Credential hint: Bearer token in browser cache

---

## Step 6: File System Analysis

**GUI:** File System Analysis → Load disk image → Analyze

**Findings:**
- NTFS partition confirmed
- 3 MFT records with ADS (Alternate Data Streams) detected
- Cluster size: 4096 bytes
- MFT record count: 47,293 (normal for workstation)

---

## Step 7: Data Recovery

**GUI:** Data Recovery → Load disk image → Start Recovery

**What was recovered:**
- 47 deleted files from NTFS MFT
- Including: `svchost32.exe` (malware binary, deleted), `payload.ps1` (deleted PowerShell script)

---

## Step 8: Data Carving

**GUI:** Data Carving → Load disk image → Select types: exe, sqlite, pdf → Start Carving

**CLI:**
```batch
python cli/cli.py carve ^
  --image evidence/A1B2C3D4/disk_images/disk_A1B2C3D4_PhysicalDrive0_20250101_144500.raw ^
  --case A1B2C3D4 ^
  --examiner "Jane Smith" ^
  --types exe,sqlite,pdf ^
  --json
```

**Carved files:**
- 12 executables (3 flagged suspicious — contain C2 URL strings)
- 4 SQLite databases (browser history, cookies)
- 2 PDF files

---

## Step 9: AI Analysis (Optional)

**GUI:** AI Analysis → Paste findings → Run AI Analysis

**Prompt example:**
```
Analyze these findings from a malware incident on a Windows 10 workstation:

SUSPICIOUS INDICATORS:
[paste findings from RAM + disk analysis]

Provide: executive summary, attack timeline hypothesis, and 5 investigation questions.
```

**AI Output** (summarized):
> "Based on the provided artifacts, this appears to be a targeted attack using certutil.exe
> to download and decode a payload, followed by PowerShell execution. Persistence was
> established via a Registry Run key. C2 communication occurred via HTTPS to a Russian-
> registered domain. Investigation questions: 1) What is the first execution timestamp
> of certutil.exe? 2) What decoded payload was downloaded?..."

---

## Step 10: Generate Report

**GUI:** Reports → Generate Report → HTML + PDF

**CLI:**
```batch
python cli/cli.py report ^
  --case A1B2C3D4 ^
  --examiner "Jane Smith" ^
  --formats html,pdf
```

**Output:** `reports/A1B2C3D4/report_A1B2C3D4_20250101_160000.html`

---

## Step 11: Verify Evidence Integrity

At case close, verify all evidence hashes are unchanged:

**CLI:**
```batch
python cli/cli.py verify ^
  --file evidence/A1B2C3D4/ram_captures/ram_dump_A1B2C3D4_20250101_143022.raw ^
  --sha256 a3f8e2c1...

# ✓ PASS — Evidence integrity confirmed
```

---

## Summary

| Step | Module | Key Finding |
|------|--------|-------------|
| 1 | Cases | Case IR-2025-042 created |
| 2 | RAM Capture | 16 GB RAM dump acquired |
| 3 | Disk Imaging | 512 GB disk image created |
| 4 | RAM Analysis | C2 URL + persistence key found |
| 5 | Disk Analysis | certutil + PowerShell LOLBaS confirmed |
| 6 | File System | ADS streams detected |
| 7 | Data Recovery | Deleted malware binary recovered |
| 8 | Data Carving | 3 suspicious executables carved |
| 9 | AI Analysis | Attack scenario hypothesis generated |
| 10 | Reporting | Full forensic report produced |
| 11 | Verification | All evidence integrity confirmed |

**Total time:** ~45 minutes for data acquisition, ~2 hours for analysis.
