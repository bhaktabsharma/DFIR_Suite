"""
DFIR Toolkit - Core Systems Unit Tests
Run with: pytest tests/ -v
"""
import os
import sys
import pytest
import tempfile
import hashlib
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

# Point DB to a temp file for tests
import tempfile
_tmp_db = tempfile.mktemp(suffix=".db")
os.environ["DFIR_TEST_DB"] = _tmp_db

from backend.config import DB_PATH
import backend.core.database as db_module
db_module.DB_PATH = Path(_tmp_db)  # redirect DB for tests

from backend.core.database       import init_db, get_db
from backend.core.hash_manager   import hash_file, hash_bytes, verify_file
from backend.core.audit_logger   import log_action, get_audit_log, get_log_count
from backend.core.evidence_manager import (
    create_case, get_case, list_cases, update_case, delete_case,
    register_evidence, list_evidence, get_case_stats
)


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture(scope="session", autouse=True)
def setup_db():
    """Initialize test database once for all tests."""
    init_db()
    yield
    # Cleanup
    try:
        os.unlink(_tmp_db)
    except FileNotFoundError:
        pass


@pytest.fixture
def sample_file(tmp_path):
    """Create a sample file with known content for hashing tests."""
    f = tmp_path / "sample_evidence.bin"
    f.write_bytes(b"DFIR Toolkit test evidence file - known content 12345")
    return f


@pytest.fixture
def sample_case():
    """Create and return a test case."""
    return create_case(
        name="Test Investigation 2025",
        examiner="Test Examiner",
        description="Automated test case",
        case_number="TEST-001",
        client="Test Client",
    )


# ── Hash Manager Tests ────────────────────────────────────────────────────────

class TestHashManager:

    def test_hash_bytes_sha256(self):
        data   = b"known content"
        result = hash_bytes(data)
        expected = hashlib.sha256(data).hexdigest()
        assert result["sha256"] == expected

    def test_hash_bytes_md5(self):
        data   = b"known content"
        result = hash_bytes(data)
        expected = hashlib.md5(data).hexdigest()
        assert result["md5"] == expected

    def test_hash_bytes_size(self):
        data   = b"hello world"
        result = hash_bytes(data)
        assert result["size"] == len(data)

    def test_hash_file(self, sample_file):
        result = hash_file(str(sample_file))
        assert len(result.sha256) == 64       # SHA256 hex = 64 chars
        assert len(result.md5) == 32          # MD5 hex = 32 chars
        assert result.size > 0
        assert result.file_path == str(sample_file)

    def test_hash_file_deterministic(self, sample_file):
        """Same file hashed twice must produce identical results."""
        r1 = hash_file(str(sample_file))
        r2 = hash_file(str(sample_file))
        assert r1.sha256 == r2.sha256
        assert r1.md5    == r2.md5

    def test_hash_file_not_found(self):
        with pytest.raises(FileNotFoundError):
            hash_file("/nonexistent/path/file.bin")

    def test_verify_file_pass(self, sample_file):
        result   = hash_file(str(sample_file))
        verified = verify_file(str(sample_file), result.sha256)
        assert verified["verified"]        is True
        assert "PASS" in verified["status"]
        assert verified["actual_sha256"]   == result.sha256

    def test_verify_file_fail(self, sample_file):
        wrong    = "0" * 64
        verified = verify_file(str(sample_file), wrong)
        assert verified["verified"]    is False
        assert "FAIL" in verified["status"]

    def test_hash_empty_file(self, tmp_path):
        f = tmp_path / "empty.bin"
        f.write_bytes(b"")
        result = hash_file(str(f))
        assert result.size == 0
        assert result.sha256 == hashlib.sha256(b"").hexdigest()

    def test_hash_large_file(self, tmp_path):
        """Test streaming hash on a 2MB file."""
        f = tmp_path / "large.bin"
        f.write_bytes(b"X" * 2 * 1024 * 1024)
        result = hash_file(str(f))
        assert result.size == 2 * 1024 * 1024

    def test_hash_saved_to_registry(self, sample_file):
        """Hash result should persist to hash_registry table."""
        import backend.core.database as _db_mod
        import backend.core.hash_manager as _hm_mod
        # Ensure both modules use the same DB path
        result = hash_file(str(sample_file), case_id=None, note="registry_test")
        with _db_mod.get_db() as conn:
            row = conn.execute(
                "SELECT * FROM hash_registry ORDER BY id DESC LIMIT 1"
            ).fetchone()
        assert row is not None
        assert row["sha256"] == result.sha256


# ── Evidence Manager Tests ────────────────────────────────────────────────────

class TestEvidenceManager:

    def test_create_case(self, sample_case):
        assert sample_case is not None
        assert sample_case["name"] == "Test Investigation 2025"
        assert sample_case["examiner"] == "Test Examiner"
        assert sample_case["status"] == "active"
        assert len(sample_case["id"]) == 8   # 8-char uppercase ID

    def test_get_case(self, sample_case):
        fetched = get_case(sample_case["id"])
        assert fetched is not None
        assert fetched["id"] == sample_case["id"]

    def test_get_case_not_found(self):
        assert get_case("XXXXXXXX") is None

    def test_list_cases(self, sample_case):
        cases = list_cases()
        ids   = [c["id"] for c in cases]
        assert sample_case["id"] in ids

    def test_list_cases_by_status(self, sample_case):
        active = list_cases("active")
        assert all(c["status"] == "active" for c in active)

    def test_update_case(self, sample_case):
        updated = update_case(sample_case["id"], name="Updated Name")
        assert updated["name"] == "Updated Name"

    def test_delete_case_soft(self, sample_case):
        # Create a disposable case
        c = create_case("Temp Case", "Tester")
        delete_case(c["id"], "Tester")
        refreshed = get_case(c["id"])
        assert refreshed["status"] == "deleted"

    def test_register_evidence(self, sample_case, sample_file):
        item = register_evidence(
            case_id       = sample_case["id"],
            name          = "RAM Dump 001",
            evidence_type = "memory_dump",
            examiner      = "Test Examiner",
            source_path   = str(sample_file),
            sha256        = "a" * 64,
            md5           = "b" * 32,
            size          = 1024,
            notes         = "Captured from target machine",
            module        = "ram_capture",
        )
        assert item is not None
        assert item["name"]    == "RAM Dump 001"
        assert item["case_id"] == sample_case["id"]

    def test_list_evidence(self, sample_case, sample_file):
        register_evidence(
            case_id=sample_case["id"], name="Disk Image 001",
            evidence_type="disk_image", examiner="Test Examiner"
        )
        items = list_evidence(sample_case["id"])
        names = [i["name"] for i in items]
        assert "Disk Image 001" in names

    def test_get_case_stats(self, sample_case, sample_file):
        register_evidence(
            case_id=sample_case["id"], name="Stats Test Item",
            evidence_type="file", examiner="Test Examiner", size=4096
        )
        stats = get_case_stats(sample_case["id"])
        assert stats["evidence_count"] >= 1
        assert "log_count"   in stats
        assert "total_size"  in stats

    def test_case_folder_created(self, sample_case):
        from backend.core.evidence_manager import get_case_folder
        folder = get_case_folder(sample_case["id"])
        assert folder.exists()
        assert folder.is_dir()


# ── Audit Logger Tests ────────────────────────────────────────────────────────

class TestAuditLogger:

    def test_log_action(self):
        entry_id = log_action("test_action", "test_module", "success",
                              details="Unit test log entry")
        assert entry_id > 0

    def test_log_appears_in_db(self):
        log_action("db_test_action", "test_module", "info", details="DB test")
        entries = get_audit_log(module="test_module", limit=10)
        actions = [e["action"] for e in entries]
        assert "db_test_action" in actions

    def test_log_with_case_id(self, sample_case):
        log_action("case_action", "test_module", "success",
                   case_id=sample_case["id"], examiner="Test Examiner")
        entries = get_audit_log(case_id=sample_case["id"])
        assert len(entries) > 0

    def test_log_count(self):
        before = get_log_count()
        log_action("count_test", "test_module", "info")
        after  = get_log_count()
        assert after == before + 1

    def test_log_error(self):
        from backend.core.audit_logger import log_error
        entry_id = log_error("test_module", "Test error message")
        assert entry_id > 0

    def test_log_dict_details(self):
        details = {"key": "value", "number": 42}
        entry_id = log_action("dict_test", "test_module", details=details)
        entries  = get_audit_log(limit=1)
        assert entry_id > 0


# ── Database Tests ────────────────────────────────────────────────────────────

class TestDatabase:

    def test_init_db_idempotent(self):
        """Calling init_db() twice should not raise errors."""
        init_db()
        init_db()

    def test_get_db_context_manager(self):
        with get_db() as conn:
            row = conn.execute("SELECT 1 AS val").fetchone()
        assert row["val"] == 1

    def test_foreign_keys_enforced(self):
        """Evidence with non-existent case_id should fail."""
        with pytest.raises(Exception):
            with get_db() as conn:
                conn.execute(
                    """INSERT INTO evidence_items
                       (id, case_id, name, type, acquired_at, examiner)
                       VALUES ('test', 'NONEXISTENT', 'Test', 'file', '2025-01-01', 'Tester')"""
                )
