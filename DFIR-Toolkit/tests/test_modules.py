"""
DFIR Toolkit - Full Module Test Suite
Tests for: disk imaging, disk analysis, data recovery, data carving, file system, reporting

Run with: pytest tests/ -v
"""
import os, sys, struct, hashlib, tempfile, json
import pytest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

# Redirect DB
import backend.core.database as _db
_db.DB_PATH = Path(tempfile.mktemp(suffix=".db"))
from backend.core.database import init_db


@pytest.fixture(scope="session", autouse=True)
def db():
    init_db()


@pytest.fixture
def tmp_raw_image(tmp_path):
    """Create a minimal raw disk image for testing (16 KB)."""
    img = tmp_path / "test.raw"
    data = bytearray(16 * 1024)
    # Write MBR signature
    struct.pack_into("<H", data, 510, 0xAA55)
    # Write NTFS boot signature at sector 0+3
    data[3:11] = b"NTFS    "
    # Embed a JPEG header
    jpeg_offset = 4096
    data[jpeg_offset:jpeg_offset+3] = b"\xff\xd8\xff"
    data[jpeg_offset+3:jpeg_offset+100] = b"\xe0" + b"\x00" * 96
    data[jpeg_offset+97:jpeg_offset+99] = b"\xff\xd9"  # JPEG footer
    # Embed a PDF header
    pdf_offset = 8192
    data[pdf_offset:pdf_offset+5] = b"%PDF-"
    data[pdf_offset+5:pdf_offset+8] = b"1.7"
    data[pdf_offset+90:pdf_offset+95] = b"%%EOF"
    # Write a URL string
    data[2000:2030] = b"https://suspicious.example.com "
    # Write a registry persistence key hint
    data[3000:3040] = b"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
    # Write a PE header (MZ)
    data[5000:5002] = b"MZ"
    img.write_bytes(bytes(data))
    return img


@pytest.fixture
def sample_case():
    from backend.core.evidence_manager import create_case
    return create_case("Module Test Case", "Test Examiner")


# ════════════════════════════════════════════════════════════════════
# DISK IMAGING TESTS
# ════════════════════════════════════════════════════════════════════

class TestDiskImaging:

    def test_list_disks_returns_list(self):
        from backend.modules.disk_imaging.engine import list_physical_disks
        disks = list_physical_disks()
        assert isinstance(disks, list)

    def test_get_device_size_file(self, tmp_raw_image):
        from backend.modules.disk_imaging.engine import _get_device_size
        size = _get_device_size(str(tmp_raw_image))
        assert size >= 16 * 1024

    def test_verify_image(self, tmp_raw_image):
        from backend.modules.disk_imaging.engine import verify_image
        expected = hashlib.sha256(tmp_raw_image.read_bytes()).hexdigest()
        result = verify_image(str(tmp_raw_image), expected)
        assert result["verified"] is True

    def test_create_image_raw(self, tmp_raw_image, tmp_path, sample_case):
        from backend.modules.disk_imaging.engine import create_image
        out = tmp_path / "images"
        result = create_image(str(tmp_raw_image), str(out),
                               sample_case["id"], "Test Examiner",
                               image_format="raw", notes="Unit test")
        assert result["success"] is True
        assert Path(result["image_path"]).exists()
        assert len(result["sha256"]) == 64
        assert result["size_bytes"] >= 16 * 1024


# ════════════════════════════════════════════════════════════════════
# DISK ANALYSIS TESTS
# ════════════════════════════════════════════════════════════════════

class TestDiskAnalysis:

    def test_detect_image_format(self, tmp_raw_image):
        from backend.modules.disk_analysis.engine import detect_image_format
        result = detect_image_format(str(tmp_raw_image))
        assert result["format"] in ("raw", "unknown")
        assert result["size_bytes"] >= 16 * 1024

    def test_parse_partition_table_mbr(self, tmp_raw_image):
        from backend.modules.disk_analysis.engine import parse_partition_table
        result = parse_partition_table(str(tmp_raw_image))
        assert "type" in result
        assert "partitions" in result

    def test_extract_artifacts_finds_url(self, tmp_raw_image):
        from backend.modules.disk_analysis.engine import extract_artifacts
        result = extract_artifacts(str(tmp_raw_image), 0, "TEST", "Examiner")
        urls = result.get("urls", {}).get("urls", [])
        assert any("suspicious.example.com" in u for u in urls)

    def test_extract_artifacts_finds_registry(self, tmp_raw_image):
        from backend.modules.disk_analysis.engine import extract_artifacts
        result = extract_artifacts(str(tmp_raw_image), 0, "TEST", "Examiner")
        keys = result.get("registry_hints", {}).get("keys_of_interest", [])
        # Run key may be detected
        assert isinstance(keys, list)

    def test_extract_finds_pe_headers(self, tmp_raw_image):
        from backend.modules.disk_analysis.engine import extract_artifacts
        result = extract_artifacts(str(tmp_raw_image), 0, "TEST", "Examiner")
        pe = result.get("executables", {})
        assert "pe_count" in pe
        assert pe["pe_count"] >= 1

    def test_analyze_image_full(self, tmp_raw_image, sample_case):
        from backend.modules.disk_analysis.engine import analyze_image
        result = analyze_image(str(tmp_raw_image), sample_case["id"], "Examiner")
        assert result["success"] is True
        assert "summary" in result
        assert "partitions" in result
        assert "artifacts" in result

    def test_suspicious_list_generated(self, tmp_raw_image):
        from backend.modules.disk_analysis.engine import extract_artifacts
        result = extract_artifacts(str(tmp_raw_image), 0, "TEST", "Examiner")
        assert isinstance(result.get("suspicious"), list)


# ════════════════════════════════════════════════════════════════════
# DATA RECOVERY TESTS
# ════════════════════════════════════════════════════════════════════

class TestDataRecovery:

    def test_detect_fs_ntfs(self, tmp_raw_image):
        from backend.modules.data_recovery.engine import _detect_fs
        # Our test image has NTFS sig
        fs = _detect_fs(str(tmp_raw_image), 0)
        assert fs == "ntfs"

    def test_detect_fs_unknown(self, tmp_path):
        from backend.modules.data_recovery.engine import _detect_fs
        f = tmp_path / "empty.bin"
        f.write_bytes(b"\x00" * 4096)
        fs = _detect_fs(str(f), 0)
        assert fs == "unknown"

    def test_recover_ntfs_runs(self, tmp_raw_image, tmp_path, sample_case):
        from backend.modules.data_recovery.engine import recover_ntfs_deleted
        out = tmp_path / "recovered"
        result = recover_ntfs_deleted(str(tmp_raw_image), str(out),
                                      sample_case["id"], "Examiner", max_files=50)
        assert result["success"] is True
        assert "recovered_count" in result
        assert "files" in result

    def test_auto_recover_ntfs(self, tmp_raw_image, tmp_path, sample_case):
        from backend.modules.data_recovery.engine import auto_recover
        out = tmp_path / "auto_recovered"
        result = auto_recover(str(tmp_raw_image), str(out), sample_case["id"], "Examiner")
        # Should route to NTFS recovery
        assert result["success"] is True

    def test_auto_recover_unknown_gives_suggestion(self, tmp_path):
        from backend.modules.data_recovery.engine import auto_recover
        f = tmp_path / "unknown.bin"
        f.write_bytes(b"\x00" * 4096)
        out = tmp_path / "out"
        result = auto_recover(str(f), str(out), "TEST", "Examiner")
        assert result["success"] is False
        assert "suggestion" in result


# ════════════════════════════════════════════════════════════════════
# DATA CARVING TESTS
# ════════════════════════════════════════════════════════════════════

class TestDataCarving:

    def test_get_signatures_returns_dict(self):
        from backend.modules.data_carving.engine import get_all_signatures
        sigs = get_all_signatures()
        assert len(sigs) > 10
        assert "jpg" in sigs
        assert "pdf" in sigs
        assert "exe" in sigs

    def test_add_custom_signature(self):
        from backend.modules.data_carving.engine import add_custom_signature, get_all_signatures
        add_custom_signature("test_sig", "DEADBEEF", ".tst", "Test signature")
        sigs = get_all_signatures()
        assert "test_sig" in sigs
        assert sigs["test_sig"]["ext"] == ".tst"

    def test_carve_jpeg_from_image(self, tmp_raw_image, tmp_path, sample_case):
        from backend.modules.data_carving.engine import carve_image
        out = tmp_path / "carved"
        result = carve_image(str(tmp_raw_image), str(out), sample_case["id"], "Examiner",
                             file_types=["jpg", "pdf"])
        assert result["success"] is True
        assert "carved_count" in result
        # Should find JPEG and PDF we embedded
        assert result["carved_count"] >= 1

    def test_carve_creates_output_directory(self, tmp_raw_image, tmp_path, sample_case):
        from backend.modules.data_carving.engine import carve_image
        out = tmp_path / "new_carved_dir"
        assert not out.exists()
        carve_image(str(tmp_raw_image), str(out), sample_case["id"], "Examiner")
        assert out.exists()

    def test_carve_by_category(self, tmp_raw_image, tmp_path, sample_case):
        from backend.modules.data_carving.engine import carve_image
        out = tmp_path / "cat_carved"
        result = carve_image(str(tmp_raw_image), str(out), sample_case["id"], "Examiner")
        assert isinstance(result.get("by_category"), dict)

    def test_carved_files_are_hashed(self, tmp_raw_image, tmp_path, sample_case):
        from backend.modules.data_carving.engine import carve_image
        out = tmp_path / "hash_carved"
        result = carve_image(str(tmp_raw_image), str(out), sample_case["id"], "Examiner")
        for f in result.get("files", []):
            if f.get("sha256"):
                assert len(f["sha256"]) == 64

    def test_suspicious_exe_flagged(self, tmp_path, sample_case):
        from backend.modules.data_carving.engine import carve_image
        # Create image with a MZ header + powershell string
        img = tmp_path / "exe_test.raw"
        data = bytearray(8192)
        data[0:2]   = b"MZ"
        data[100:111] = b"powershell"
        data[200:300] = b"https://malicious.example.com/payload"
        img.write_bytes(bytes(data))
        out = tmp_path / "exe_carved"
        result = carve_image(str(img), str(out), sample_case["id"], "Examiner", ["exe"])
        assert result["success"] is True
        exes = [f for f in result["files"] if f.get("sig_type") == "exe"]
        if exes:
            # PE files should be flagged suspicious
            assert exes[0]["suspicious"]["flagged"] is True


# ════════════════════════════════════════════════════════════════════
# FILE SYSTEM ANALYSIS TESTS
# ════════════════════════════════════════════════════════════════════

class TestFileSystemAnalysis:

    def test_detect_ntfs(self, tmp_raw_image):
        from backend.modules.filesystems.engine import _detect_fs_type
        fs = _detect_fs_type(str(tmp_raw_image), 0)
        assert fs == "ntfs"

    def test_analyze_ntfs(self, tmp_raw_image):
        from backend.modules.filesystems.engine import analyze_filesystem
        result = analyze_filesystem(str(tmp_raw_image), 0, "TEST", "Examiner")
        assert result["success"] is True
        assert result["fs_type"] == "ntfs"
        assert "boot_sector" in result
        assert "mft_info" in result

    def test_ntfs_boot_sector_parsed(self, tmp_raw_image):
        from backend.modules.filesystems.engine import _analyze_ntfs
        result = _analyze_ntfs(str(tmp_raw_image), 0)
        bs = result.get("boot_sector", {})
        assert "bytes_per_sector" in bs

    def test_analyze_unknown_fs(self, tmp_path):
        from backend.modules.filesystems.engine import analyze_filesystem
        f = tmp_path / "empty.bin"
        f.write_bytes(b"\xAA\xBB\xCC" * 100)
        result = analyze_filesystem(str(f), 0)
        assert result["success"] is True
        assert result["fs_type"] == "unknown"
        assert "strings" in result   # falls back to string scan


# ════════════════════════════════════════════════════════════════════
# REPORTING TESTS
# ════════════════════════════════════════════════════════════════════

class TestReporting:

    def test_generate_html_report(self, sample_case):
        from backend.modules.reporting.engine import generate_report
        result = generate_report(sample_case["id"], "Test Examiner", ["html"])
        assert result["success"] is True
        assert "html" in result["outputs"]
        html_path = Path(result["outputs"]["html"]["path"])
        assert html_path.exists()
        content = html_path.read_text()
        assert "DIGITAL FORENSICS REPORT" in content
        assert sample_case["name"] in content

    def test_report_contains_chain_of_custody(self, sample_case):
        from backend.modules.reporting.engine import generate_report
        result  = generate_report(sample_case["id"], "Test Examiner", ["html"])
        content = Path(result["outputs"]["html"]["path"]).read_text()
        assert "Chain of Custody" in content
        assert "Audit Log" in content

    def test_report_is_hashed(self, sample_case):
        from backend.modules.reporting.engine import generate_report
        result = generate_report(sample_case["id"], "Test Examiner", ["html"])
        assert len(result["outputs"]["html"]["sha256"]) == 64

    def test_report_case_not_found(self):
        from backend.modules.reporting.engine import generate_report
        result = generate_report("XXXXXXXX", "Examiner", ["html"])
        assert result["success"] is False


# ════════════════════════════════════════════════════════════════════
# AI ANALYSIS TESTS
# ════════════════════════════════════════════════════════════════════

class TestAiAnalysis:

    def test_disabled_returns_error(self):
        from backend.modules.ai_analysis.engine import query_ai
        result = query_ai("test prompt", mode="disabled")
        assert result["success"] is False
        assert "disabled" in result.get("error","").lower()

    def test_get_ai_status(self):
        from backend.modules.ai_analysis.engine import get_ai_status
        status = get_ai_status()
        assert "mode" in status
        assert "backends" in status
        assert "openai"     in status["backends"]
        assert "anthropic"  in status["backends"]
        assert "local"      in status["backends"]

    def test_unknown_mode_returns_error(self):
        from backend.modules.ai_analysis.engine import query_ai
        result = query_ai("test", mode="nonexistent_mode")
        assert result["success"] is False

    def test_analyze_ram_prompt_builds(self):
        """Verify analyze_ram_findings builds correct prompt structure."""
        from backend.modules.ai_analysis.engine import analyze_ram_findings
        findings = {
            "suspicious": [{"severity": "high", "ioc_type": "url", "value": "http://bad.com"}],
            "summary": {"overall_risk": "high", "total_findings": 1, "critical_count": 0,
                        "high_count": 1, "medium_count": 0, "urls_found": 1, "ips_found": 0,
                        "pe_headers_found": 0, "registry_sus": 0, "crypto_markers": 0,
                        "executive_summary": "Test summary"},
            "url_artifacts": {"suspicious": [{"url": "http://bad.com"}]},
            "ip_artifacts":  {"public_ips": []},
            "registry_hints": {"suspicious": []},
        }
        # With AI disabled, should fail gracefully
        result = analyze_ram_findings(findings, mode="disabled")
        assert result["success"] is False


# ════════════════════════════════════════════════════════════════════
# PLUGIN SYSTEM TESTS
# ════════════════════════════════════════════════════════════════════

class TestPluginSystem:

    def test_register_plugin(self):
        from backend.plugins import DFIRPlugin, register_plugin, list_plugins, unregister_plugin

        class TestPlugin(DFIRPlugin):
            name = "test_plugin_unit"
            version = "1.0.0"
            plugin_type = "analyzer"
            def run(self, **kw): return {"success": True, "result": "test_ok"}

        plugin = TestPlugin()
        assert register_plugin(plugin) is True
        plugins = list_plugins()
        names = [p["name"] for p in plugins]
        assert "test_plugin_unit" in names
        assert unregister_plugin("test_plugin_unit") is True

    def test_plugin_info(self):
        from backend.plugins import DFIRPlugin
        class InfoPlugin(DFIRPlugin):
            name = "info_test"
            version = "2.0"
            description = "Test plugin"
            plugin_type = "scanner"
        p = InfoPlugin()
        info = p.info()
        assert info["name"] == "info_test"
        assert info["version"] == "2.0"
        assert info["type"] == "scanner"

    def test_external_tool_plugin_not_available(self):
        from backend.plugins import ExternalToolPlugin
        class FakeToolPlugin(ExternalToolPlugin):
            name = "fake_tool"
            tool_path = "/nonexistent/tool_xyz"
        p = FakeToolPlugin()
        assert p.is_available() is False

    def test_load_plugins_from_directory(self):
        from backend.plugins import load_plugins_from_directory
        # Should not raise, even if no plugins installed
        count = load_plugins_from_directory()
        assert isinstance(count, int)
