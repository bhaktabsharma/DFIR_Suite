"""
DFIR Toolkit - Integration Tests
Full end-to-end workflow: create case → acquire → analyze → report.
"""
import sys, json, hashlib
from pathlib import Path
import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))


@pytest.fixture(scope="module")
def ir_case():
    """Create an incident response case for all integration tests."""
    from backend.core.evidence_manager import create_case
    return create_case(
        name        = "Integration Test IR",
        examiner    = "Integration Test Runner",
        case_number = "INT-2025-001",
        description = "Automated integration test case",
    )


class TestFullWorkflow:
    """End-to-end workflow test: case → hash → carve → recover → report → timeline."""

    def test_01_case_created(self, ir_case):
        assert ir_case["id"]
        assert ir_case["name"] == "Integration Test IR"
        assert ir_case["status"] == "active"

    def test_02_hash_evidence_file(self, ir_case, tmp_disk_image):
        from backend.core.hash_manager import hash_file
        result = hash_file(str(tmp_disk_image), ir_case["id"], "integration_test")
        assert len(result.sha256) == 64
        assert result.size > 0

    def test_03_register_evidence(self, ir_case, tmp_disk_image):
        from backend.core.hash_manager import hash_file
        from backend.core.evidence_manager import register_evidence, list_evidence
        h   = hash_file(str(tmp_disk_image), ir_case["id"])
        ev  = register_evidence(
            case_id       = ir_case["id"],
            name          = "Test Disk Image",
            evidence_type = "disk_image",
            examiner      = "Integration Test Runner",
            source_path   = str(tmp_disk_image),
            stored_path   = str(tmp_disk_image),
            sha256        = h.sha256,
            md5           = h.md5,
            size          = h.size,
            module        = "disk_imaging",
        )
        assert ev["id"]
        items = list_evidence(ir_case["id"])
        assert any(i["id"] == ev["id"] for i in items)

    def test_04_analyze_disk_image(self, ir_case, tmp_disk_image):
        from backend.modules.disk_analysis.engine import analyze_image
        result = analyze_image(str(tmp_disk_image), ir_case["id"], "Integration Test Runner")
        assert result["success"]
        assert "partitions" in result
        assert "artifacts" in result
        # Should find NTFS
        assert result["partitions"]["type"] in ("MBR", "unknown")

    def test_05_carve_files(self, ir_case, tmp_disk_image, tmp_path):
        from backend.modules.data_carving.engine import carve_image
        out    = tmp_path / "integration_carved"
        result = carve_image(
            str(tmp_disk_image), str(out),
            ir_case["id"], "Integration Test Runner",
            file_types=["jpg", "pdf"]
        )
        assert result["success"]
        assert result["carved_count"] >= 1   # At minimum JPEG or PDF should be found

    def test_06_recover_deleted(self, ir_case, tmp_disk_image, tmp_path):
        from backend.modules.data_recovery.engine import recover_ntfs_deleted
        out    = tmp_path / "integration_recovered"
        result = recover_ntfs_deleted(
            str(tmp_disk_image), str(out),
            ir_case["id"], "Integration Test Runner"
        )
        assert result["success"]
        assert isinstance(result["files"], list)

    def test_07_analyze_filesystem(self, ir_case, tmp_disk_image):
        from backend.modules.filesystems.engine import analyze_filesystem
        result = analyze_filesystem(
            str(tmp_disk_image), 0,
            ir_case["id"], "Integration Test Runner"
        )
        assert result["success"]
        assert result["fs_type"] == "ntfs"
        assert "boot_sector" in result

    def test_08_generate_report(self, ir_case):
        from backend.modules.reporting.engine import generate_report
        result = generate_report(ir_case["id"], "Integration Test Runner", ["html"])
        assert result["success"]
        assert "html" in result["outputs"]
        html_path = Path(result["outputs"]["html"]["path"])
        assert html_path.exists()
        content = html_path.read_text()
        assert "DIGITAL FORENSICS REPORT" in content
        assert "Integration Test IR" in content
        assert "Chain of Custody" in content

    def test_09_build_timeline(self, ir_case):
        from backend.modules.timeline.engine import build_case_timeline
        result = build_case_timeline(ir_case["id"])
        assert result["success"]
        # Should have entries from previous test steps
        assert result["stats"]["total_entries"] > 0
        assert "date_range_start" in result["stats"]
        # All entries must have timestamp
        for e in result["entries"]:
            assert "timestamp" in e

    def test_10_verify_evidence_integrity(self, ir_case, tmp_disk_image):
        from backend.core.hash_manager import hash_file, verify_file
        h      = hash_file(str(tmp_disk_image), ir_case["id"], "final_integrity_check")
        result = verify_file(str(tmp_disk_image), h.sha256)
        assert result["verified"] is True
        assert "PASS" in result["status"]

    def test_11_audit_log_populated(self, ir_case):
        from backend.core.audit_logger import get_audit_log, get_log_count
        count   = get_log_count(ir_case["id"])
        entries = get_audit_log(case_id=ir_case["id"], limit=200)
        assert count > 0
        assert len(entries) > 0
        # All entries should have required fields
        for e in entries:
            assert "timestamp" in e
            assert "action" in e
            assert "module" in e
            assert "status" in e

    def test_12_case_stats_accurate(self, ir_case):
        from backend.core.evidence_manager import get_case_stats
        stats = get_case_stats(ir_case["id"])
        assert stats["evidence_count"] >= 1
        assert stats["log_count"] > 0

    def test_13_ai_disabled_mode(self, ir_case):
        """AI in disabled mode should fail gracefully — never crash."""
        from backend.modules.ai_analysis.engine import (
            query_ai, analyze_ram_findings, analyze_disk_findings
        )
        r = query_ai("test", mode="disabled")
        assert r["success"] is False
        assert r.get("mode") == "disabled"

        r2 = analyze_ram_findings({}, mode="disabled")
        assert r2["success"] is False

    def test_14_hash_mismatch_detected(self, tmp_evidence_file):
        """A tampered file must fail hash verification."""
        from backend.core.hash_manager import hash_file, verify_file
        original = hash_file(str(tmp_evidence_file))
        # Tamper the file
        with open(tmp_evidence_file, "ab") as f:
            f.write(b"TAMPERED")
        result = verify_file(str(tmp_evidence_file), original.sha256)
        assert result["verified"] is False
        assert "FAIL" in result["status"]

    def test_15_plugin_system_extensible(self):
        """Plugin system should load without errors and be extensible."""
        from backend.plugins import (
            DFIRPlugin, ExternalToolPlugin, register_plugin,
            unregister_plugin, list_plugins, load_plugins_from_directory
        )

        class WorkflowPlugin(DFIRPlugin):
            name = "integration_workflow_plugin"
            version = "1.0.0"
            plugin_type = "analyzer"
            def run(self, **kw):
                return {"success": True, "workflow": "complete"}

        p = WorkflowPlugin()
        assert register_plugin(p)
        plugins = list_plugins()
        assert any(pl["name"] == "integration_workflow_plugin" for pl in plugins)
        result = p.run(case_id="TEST")
        assert result["success"]
        assert unregister_plugin("integration_workflow_plugin")
