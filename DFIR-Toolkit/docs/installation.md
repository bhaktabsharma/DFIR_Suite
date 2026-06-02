# DFIR Toolkit — Installation Guide

## Prerequisites

| Requirement | Version  | Download |
|-------------|----------|----------|
| Python      | 3.10+    | https://python.org/downloads |
| Node.js     | 18+      | https://nodejs.org |
| pip         | latest   | (bundled with Python) |
| npm         | 9+       | (bundled with Node.js) |

**Recommended OS:** Windows 10 / 11 (64-bit)
**RAM:** 4 GB minimum, 8 GB recommended
**Disk:** 10 GB free (more for evidence storage)

---

## Step 1 — Install Python

1. Download Python 3.10+ from https://python.org/downloads
2. During installation: ✅ check **"Add Python to PATH"**
3. Verify: open Command Prompt → `python --version`

---

## Step 2 — Install Node.js

1. Download Node.js LTS from https://nodejs.org
2. Install with default options
3. Verify: `node --version` and `npm --version`

---

## Step 3 — Install DFIR Toolkit

```batch
:: Navigate to the DFIR-Toolkit folder
cd DFIR-Toolkit

:: Run the installer
install.bat
```

This will:
- Install Python backend packages (`pip install -r backend/requirements.txt`)
- Install Electron frontend packages (`npm install` inside `electron/`)
- Create runtime folders: `evidence/`, `reports/`, `logs/`, `temp/`

---

## Step 4 — Launch the Tool

```batch
start.bat
```

A splash screen appears while the Python backend starts.
The main DFIR Toolkit window opens automatically.

---

## Optional: Install Forensic Tool Integrations

### Volatility 3 (RAM Analysis)
```batch
pip install volatility3
```

### WinPmem (RAM Capture on Windows)
Download from: https://github.com/Velocidex/WinPmem/releases
Place `winpmem.exe` in: `backend/modules/ram_capture/tools/`

### AVML (Linux RAM Capture)
```bash
# Download from: https://github.com/microsoft/avml/releases
chmod +x avml
cp avml backend/modules/ram_capture/tools/
```

---

## Troubleshooting

### "Python not found"
- Reinstall Python and check **"Add Python to PATH"**
- Or use the full path: `C:\Python310\python.exe`

### "pip install failed for weasyprint"
- WeasyPrint needs GTK. Run:
  ```batch
  pip install reportlab jinja2
  ```
  PDF export will use reportlab instead.

### "Backend failed to start" in Electron
- Run manually to see errors:
  ```batch
  cd DFIR-Toolkit
  python -m uvicorn backend.main:app --host 127.0.0.1 --port 7731
  ```
- Check for Python version or missing packages.

### Running Tests
```batch
cd DFIR-Toolkit
pip install pytest pytest-asyncio httpx
pytest tests/ -v
```

---

## Folder Structure After Install

```
DFIR-Toolkit/
├── evidence/          ← Evidence files stored here (portable)
├── reports/           ← Generated reports saved here
├── logs/              ← Audit logs
├── temp/              ← Temporary working files
├── dfir_toolkit.db    ← SQLite database (auto-created)
├── backend/           ← Python forensic engine
├── electron/          ← UI application
│   └── node_modules/  ← Created by npm install
└── ...
```
