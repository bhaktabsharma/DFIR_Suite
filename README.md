# 🔍 DFIR Toolkit — Digital Forensics All-in-One Suite

> **For authorized forensic investigation, incident response, lab work, and educational use ONLY.**
> Always obtain proper legal authorization before conducting any forensic investigation.

---

## 📋 Overview

DFIR Toolkit is a professional, cross-platform Digital Forensics and Incident Response (DFIR) suite
built for Windows (Linux support planned). It combines RAM acquisition, memory analysis, disk imaging,
disk analysis, file system parsing, data recovery, data carving, and AI-assisted reporting into a
single organized toolkit with a modern dark UI.

**Inspired by:** Autopsy, FTK Imager, Volatility, PhotoRec, Scalpel, Sleuth Kit

---

## 🧱 Architecture

```
DFIR-Toolkit/
├── backend/            Python FastAPI backend (forensic engine)
│   ├── core/           Evidence manager, hash manager, audit logger, database
│   └── modules/        Forensic modules (RAM, Disk, FS, Carving, Reports, AI)
├── electron/           Electron frontend (modern dark UI)
│   └── renderer/       HTML/CSS/JS interface
├── cli/                Command-line interface
├── docs/               Full documentation
├── tests/              Unit tests
├── evidence/           Auto-created: stores captured evidence (portable)
├── reports/            Auto-created: generated reports (portable)
└── logs/               Auto-created: audit logs (portable)
```

---

## ⚙️ Requirements

- **Python** 3.10 or higher
- **Node.js** 18 or higher + npm
- **Windows** 10/11 (Administrator recommended for acquisition modules)
- **RAM:** 4 GB minimum, 8 GB recommended
- **Storage:** 10 GB free minimum (more for evidence storage)

---

## 🚀 Installation

### Windows (Recommended)
```batch
install.bat
Bypass smart app blocking- (if smart app control shows then- Go properties of install.bat-security-check unblock)
```

### Linux (Coming Soon)
```bash
chmod +x install.sh && ./install.sh
```

---

## ▶️ Starting the Tool

```batch
start.bat
```
This starts the Python backend server and launches the Electron UI.

---

## 🔒 Legal Notice

This tool is intended ONLY for:
- Authorized digital forensic investigations
- Corporate incident response (with authorization)
- Malware analysis in isolated lab environments
- Educational/training purposes

**Never use this tool on systems you do not own or have explicit written permission to examine.**

---

## 📦 Module Status

| Module            | Status        | Stage |
|-------------------|---------------|-------|
| Core Systems      | ✅ Complete   | 1     |
| RAM Capture       | 🔄 Stage 2    | 2     |
| RAM Analysis      | 🔄 Stage 2    | 2     |
| Disk Imaging      | 🔄 Stage 3    | 3     |
| Disk Analysis     | 🔄 Stage 3    | 3     |
| File System       | 🔄 Stage 4    | 4     |
| Data Recovery     | 🔄 Stage 4    | 4     |
| Data Carving      | 🔄 Stage 4    | 4     |
| Reporting         | 🔄 Stage 5    | 5     |
| AI Analysis       | 🔄 Stage 5    | 5     |
| CLI               | 🔄 Stage 6    | 6     |

---

## 👨‍💻 Developer Guide

See `docs/developer_guide.md` for module architecture, adding new modules, and plugin system.

---

### ☕ Support This Project

If you find this project useful, consider supporting its development. Support is optional and helps maintain the project and create more free open-source cybersecurity and developer tools.

[![Buy Me a Coffee](https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png)](https://www.buymeacoffee.com/bhaktabsharma)

[Buy me a coffee](https://www.buymeacoffee.com/bhaktabsharma)

[![GitHub Sponsors](https://img.shields.io/badge/Sponsor-GitHub%20Sponsors-EA4AAA?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/bhaktabsharma)

---

## 📄 License

For authorized professional and educational use only.
