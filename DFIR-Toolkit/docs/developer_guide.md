# DFIR Toolkit — Developer Guide

## Architecture

```
DFIR-Toolkit/
├── backend/                    Python FastAPI backend
│   ├── main.py                 FastAPI app, route registration, startup
│   ├── config.py               Global config (paths, ports, AI settings)
│   ├── core/
│   │   ├── database.py         SQLite schema, connection manager
│   │   ├── evidence_manager.py Case CRUD, evidence registration, chain of custody
│   │   ├── hash_manager.py     SHA256/MD5 streaming hasher, registry
│   │   └── audit_logger.py     Tamper-evident audit logging
│   ├── modules/
│   │   └── <module>/
│   │       ├── __init__.py
│   │       ├── engine.py       Core forensic logic
│   │       └── routes.py       FastAPI router (GET/POST endpoints)
│   └── plugins/
│       └── __init__.py         Plugin base classes + loader
├── electron/
│   ├── main.js                 Electron main process, spawns Python backend
│   ├── preload.js              Secure contextBridge API
│   └── renderer/
│       ├── index.html          SPA shell — all pages in one file
│       ├── css/styles.css      Dark cyber forensics theme
│       └── js/
│           ├── api.js          API client (fetch wrappers)
│           ├── app.js          Navigation, dashboard, cases, settings
│           └── pages/
│               ├── ram_capture.js
│               ├── ram_analysis.js
│               └── all_modules.js   All Stage 3-5 pages
├── cli/cli.py                  Full CLI with colored output
├── plugins/                    User plugin directory
├── tests/
│   ├── test_core.py            Core system tests (31 tests)
│   └── test_modules.py         Module tests (39 tests)
└── docs/                       Documentation
```

## Adding a New Module

### 1. Create module directory
```
backend/modules/my_module/
    __init__.py
    engine.py      ← forensic logic
    routes.py      ← FastAPI router
```

### 2. engine.py structure
```python
from backend.core.audit_logger import log_action
from backend.core.hash_manager import hash_file

def analyze_something(path: str, case_id: str, examiner: str) -> dict:
    log_action("analyze_start", "my_module", "info", case_id=case_id)
    # ... your logic ...
    return {"success": True, "findings": [...]}
```

### 3. routes.py structure
```python
from fastapi import APIRouter
from backend.modules.my_module.engine import analyze_something

router = APIRouter(prefix="/my_module", tags=["My Module"])

@router.get("/status")
def status():
    return {"module": "my_module", "status": "ready"}

@router.post("/analyze")
def analyze(req: AnalysisRequest):
    return analyze_something(req.path, req.case_id, req.examiner)
```

### 4. Register in main.py
```python
from backend.modules.my_module.routes import router as my_module_router
app.include_router(my_module_router, prefix="/api")
```

### 5. Add frontend page
```javascript
// In electron/renderer/js/pages/all_modules.js
window.myModule = (() => {
  async function load() {
    document.getElementById("page-my_module").innerHTML = `...`;
  }
  return { load };
})();
```

### 6. Wire navigation in app.js
```javascript
case "my_module": window.myModule?.load(); break;
```

---

## Writing a Plugin

```python
# backend/plugins/my_plugin/plugin.py
from backend.plugins import DFIRPlugin

class MyPlugin(DFIRPlugin):
    name        = "my_plugin"
    version     = "1.0.0"
    author      = "Your Name"
    description = "What this plugin does"
    plugin_type = "scanner"   # analyzer | importer | reporter | scanner | tool
    module      = "disk_analysis"   # Which module this extends

    def activate(self):
        """Initialize. Load rules, connect to DB, etc."""
        pass

    def run(self, file_path: str, **kwargs) -> dict:
        """Main plugin logic."""
        return {
            "success":  True,
            "plugin":   self.name,
            "findings": [],
        }
```

Add `plugin.json`:
```json
{
  "disabled": false,
  "description": "My plugin"
}
```

---

## API Reference

All endpoints are at `http://127.0.0.1:7731/api/`

### Core
| Method | Path | Description |
|--------|------|-------------|
| GET | /health | Backend health check |
| GET | /system | System info |
| POST | /cases | Create case |
| GET | /cases | List cases |
| GET | /cases/{id} | Get case |
| POST | /hash | Hash a file |
| POST | /hash/verify | Verify file hash |
| GET | /audit | Audit log |
| GET/POST | /settings | App settings |

### Modules
| Method | Path | Description |
|--------|------|-------------|
| GET | /ram_capture/check | Pre-capture checklist |
| GET | /ram_capture/memory-info | System memory details |
| POST | /ram_capture/capture | Start RAM capture |
| GET | /ram_capture/progress/{case_id} | Capture progress |
| POST | /ram_analysis/analyze | Start RAM analysis |
| GET | /ram_analysis/result/{job_id} | Analysis results |
| GET | /disk_imaging/disks | List physical disks |
| POST | /disk_imaging/image | Start disk imaging |
| POST | /disk_analysis/analyze | Full disk analysis |
| POST | /disk_analysis/partitions | Parse partition table |
| POST | /data_recovery/recover | Recover deleted files |
| POST | /data_carving/carve | Carve files |
| GET | /data_carving/signatures | List file signatures |
| POST | /filesystems/analyze | Analyze file system |
| POST | /reporting/generate | Generate report |
| POST | /ai_analysis/query | Custom AI query |
| POST | /ai_analysis/analyze-ram | AI RAM summary |
| POST | /ai_analysis/analyze-disk | AI disk summary |

---

## Running Tests

```batch
# All tests
pytest tests/ -v

# Specific test class
pytest tests/test_core.py::TestHashManager -v

# With coverage
pip install pytest-cov
pytest tests/ --cov=backend --cov-report=html
```

---

## Code Style

- Python: PEP 8, type hints, docstrings on all public functions
- Every forensic action logs via `log_action()`
- Every file operation hashes the result
- Every module returns `{"success": bool, ...}`
- Never modify source evidence — always write to output paths
