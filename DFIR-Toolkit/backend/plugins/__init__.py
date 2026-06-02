"""
DFIR Toolkit - Plugin System
Allows adding external forensic tools and custom analyzers at runtime.

How to create a plugin:
  1. Create a folder: backend/plugins/my_plugin/
  2. Add plugin.py with a class inheriting DFIRPlugin
  3. Place plugin.json with metadata
  4. The plugin auto-registers on backend startup

Plugin types:
  - analyzer:  Adds analysis capability to existing modules
  - importer:  Adds new evidence format support
  - reporter:  Adds new report output format
  - scanner:   Adds new artifact scanner/detector
  - tool:      Wraps an external CLI forensic tool

Example plugin (YARA scanner):
  See docs/developer_guide.md for full plugin development guide.
"""
import importlib
import json
from pathlib import Path
from typing import Optional

from backend.core.audit_logger import log_action

PLUGINS_DIR = Path(__file__).parent.parent / "plugins"
_registered: dict = {}


class DFIRPlugin:
    """Base class for all DFIR Toolkit plugins."""

    name:        str = "unnamed_plugin"
    version:     str = "0.1.0"
    author:      str = ""
    description: str = ""
    plugin_type: str = "analyzer"   # analyzer | importer | reporter | scanner | tool
    module:      str = ""           # Which module this extends (e.g. 'ram_analysis')

    def activate(self):
        """Called when plugin is loaded. Initialize resources here."""
        pass

    def deactivate(self):
        """Called when plugin is unloaded. Clean up resources here."""
        pass

    def get_routes(self):
        """Return FastAPI router to register, or None."""
        return None

    def run(self, *args, **kwargs) -> dict:
        """Main plugin entry point. Override in subclass."""
        return {"success": False, "error": "Plugin.run() not implemented"}

    def info(self) -> dict:
        return {
            "name":        self.name,
            "version":     self.version,
            "author":      self.author,
            "description": self.description,
            "type":        self.plugin_type,
            "module":      self.module,
        }


class ExternalToolPlugin(DFIRPlugin):
    """Base class for plugins that wrap external CLI tools."""
    plugin_type = "tool"
    tool_path:  str = ""       # Path to the tool executable
    tool_args:  list = []      # Default arguments

    def is_available(self) -> bool:
        """Check if the external tool is installed."""
        import shutil
        return bool(self.tool_path) and (
            Path(self.tool_path).exists() or
            shutil.which(self.tool_path) is not None
        )

    def run_tool(self, args: list, timeout: int = 300) -> dict:
        """Run the external tool with given arguments."""
        import subprocess
        if not self.is_available():
            return {"success": False, "error": f"Tool not found: {self.tool_path}"}
        try:
            cmd    = [self.tool_path] + self.tool_args + args
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return {
                "success":     result.returncode == 0,
                "returncode":  result.returncode,
                "stdout":      result.stdout,
                "stderr":      result.stderr,
            }
        except subprocess.TimeoutExpired:
            return {"success": False, "error": f"Tool timed out after {timeout}s"}
        except Exception as e:
            return {"success": False, "error": str(e)}


# ── Plugin Registry ───────────────────────────────────────────────────────────

def register_plugin(plugin: DFIRPlugin) -> bool:
    """Register a plugin instance."""
    try:
        plugin.activate()
        _registered[plugin.name] = plugin
        log_action("plugin_registered", "plugin_system", "info",
                   details={"plugin": plugin.name, "type": plugin.plugin_type})
        return True
    except Exception as e:
        log_action("plugin_error", "plugin_system", "error", details=str(e))
        return False


def unregister_plugin(name: str) -> bool:
    """Unregister and deactivate a plugin."""
    if name in _registered:
        try:
            _registered[name].deactivate()
        except Exception:
            pass
        del _registered[name]
        return True
    return False


def get_plugin(name: str) -> Optional[DFIRPlugin]:
    return _registered.get(name)


def list_plugins() -> list[dict]:
    return [p.info() for p in _registered.values()]


def load_plugins_from_directory() -> int:
    """Scan plugins/ directory and auto-load all valid plugins."""
    if not PLUGINS_DIR.exists():
        PLUGINS_DIR.mkdir(parents=True, exist_ok=True)
        _create_example_plugin()
        return 0

    loaded = 0
    for plugin_dir in PLUGINS_DIR.iterdir():
        if not plugin_dir.is_dir():
            continue
        plugin_file = plugin_dir / "plugin.py"
        meta_file   = plugin_dir / "plugin.json"
        if not plugin_file.exists():
            continue
        try:
            meta = json.loads(meta_file.read_text()) if meta_file.exists() else {}
            if meta.get("disabled"):
                continue
            spec   = importlib.util.spec_from_file_location(
                f"dfir_plugin_{plugin_dir.name}", str(plugin_file)
            )
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            # Find DFIRPlugin subclass
            for attr in dir(module):
                cls = getattr(module, attr)
                if (isinstance(cls, type) and issubclass(cls, DFIRPlugin)
                        and cls is not DFIRPlugin
                        and cls is not ExternalToolPlugin):
                    instance = cls()
                    if register_plugin(instance):
                        loaded += 1
                        print(f"[Plugins] Loaded: {instance.name} v{instance.version}")
                    break
        except Exception as e:
            print(f"[Plugins] Failed to load {plugin_dir.name}: {e}")

    return loaded


def _create_example_plugin():
    """Create an example plugin directory for developers."""
    example_dir = PLUGINS_DIR / "example_yara_scanner"
    example_dir.mkdir(parents=True, exist_ok=True)
    (example_dir / "plugin.json").write_text(json.dumps({
        "disabled": True,
        "description": "Example YARA scanner plugin — enable by setting disabled=false"
    }, indent=2))
    (example_dir / "plugin.py").write_text('''"""
Example DFIR Toolkit Plugin: YARA Scanner
Scans evidence files against YARA rules.

Install yara-python: pip install yara-python
Place .yar rule files in: plugins/example_yara_scanner/rules/
"""
import os
from pathlib import Path
from backend.plugins import ExternalToolPlugin

class YaraScannerPlugin(ExternalToolPlugin):
    name        = "yara_scanner"
    version     = "1.0.0"
    author      = "DFIR Toolkit"
    description = "Scan evidence files against YARA rules"
    plugin_type = "scanner"
    module      = "disk_analysis"

    def activate(self):
        self.rules_dir = Path(__file__).parent / "rules"
        self.rules_dir.mkdir(exist_ok=True)
        # Try to compile rules
        self.compiled_rules = None
        try:
            import yara
            rule_files = list(self.rules_dir.glob("*.yar"))
            if rule_files:
                sources = {str(f.stem): str(f) for f in rule_files}
                self.compiled_rules = yara.compile(filepaths=sources)
                print(f"[YARA] Loaded {len(rule_files)} rule files")
        except ImportError:
            print("[YARA] yara-python not installed. Run: pip install yara-python")

    def run(self, file_path: str, **kwargs) -> dict:
        if not self.compiled_rules:
            return {"success": False, "error": "No YARA rules loaded or yara-python not installed"}
        try:
            import yara
            matches = self.compiled_rules.match(file_path)
            return {
                "success":   True,
                "file_path": file_path,
                "matches":   [{"rule": m.rule, "tags": m.tags, "meta": m.meta} for m in matches],
                "hit_count": len(matches),
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
''')
    (example_dir / "rules" / "README.txt").write_text(
        "Place YARA rule files (.yar) here.\n"
        "Rules will be auto-compiled when the plugin activates.\n\n"
        "Find community rules at: https://github.com/Yara-Rules/rules\n"
    )
    print("[Plugins] Created example YARA plugin at plugins/example_yara_scanner/")
