"""
DFIR Toolkit - pytest configuration
Shared fixtures available across all test files.
"""
import os, sys, tempfile
from pathlib import Path
import pytest

# Ensure project root is in path
sys.path.insert(0, str(Path(__file__).parent))

# Redirect database to temp file for tests
import backend.core.database as _db
_TEST_DB = Path(tempfile.mktemp(suffix=".test.db"))
_db.DB_PATH = _TEST_DB


@pytest.fixture(scope="session", autouse=True)
def init_test_database():
    """Initialize test database once per session."""
    from backend.core.database import init_db
    init_db()
    yield
    # Cleanup
    try:
        _TEST_DB.unlink()
    except FileNotFoundError:
        pass


@pytest.fixture(scope="session")
def shared_case():
    """A case shared across test files."""
    from backend.core.evidence_manager import create_case
    return create_case("Shared Test Case", "pytest", description="Auto-created by conftest")


@pytest.fixture
def tmp_evidence_file(tmp_path):
    """A temporary file simulating evidence."""
    f = tmp_path / "evidence.bin"
    f.write_bytes(b"DFIR Toolkit evidence simulation data" + b"\x00" * 100)
    return f


@pytest.fixture
def tmp_disk_image(tmp_path):
    """Minimal raw disk image (16KB) with NTFS signature and embedded artifacts."""
    import struct
    img  = tmp_path / "test_disk.raw"
    data = bytearray(16 * 1024)
    # MBR boot signature
    struct.pack_into("<H", data, 510, 0xAA55)
    # NTFS signature
    data[3:11] = b"NTFS    "
    # JPEG header
    data[4096:4099] = b"\xff\xd8\xff"
    data[4194:4196] = b"\xff\xd9"
    # PDF header + footer
    data[8192:8197] = b"%PDF-"
    data[8290:8295] = b"%%EOF"
    # URL artifact
    data[2000:2040] = b"https://suspicious-c2.example.com/cb"
    # PE header (MZ)
    data[5000:5002] = b"MZ"
    img.write_bytes(bytes(data))
    return img
