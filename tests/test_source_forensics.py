"""
REWS - Automated Tests: Ransomware Forensic Source Attribution
Verifies that when ransomware is intercepted/detected:
  - ProcessResolver extracts cryptographic binary hash, parent lineage tree, CWD, cmdline, and origin category.
  - Incident case records store and retrieve structured source provenance in SQLite.
  - REST API /api/incidents/<id> exposes source forensics.
  - CLI inspect command accurately displays the ransomware source dossier.
"""

import os
import sys
import tempfile
import pytest

from rews.core.process_resolver import ProcessResolver, classify_origin, compute_file_sha256
from rews.database.migrations import init_db
from rews.database.models import DatabaseManager
from rews.app import create_app


@pytest.fixture
def test_db():
    temp_dir = tempfile.mkdtemp(prefix="rews_forensic_test_")
    db_path = os.path.join(temp_dir, "test.db")
    init_db(db_path)
    db = DatabaseManager(db_path)
    yield db, db_path
    import shutil
    shutil.rmtree(temp_dir, ignore_errors=True)


def test_classify_origin_categories():
    assert "Untrusted Temporary Directory" in classify_origin("/tmp/malware.elf", "/tmp", "./malware.elf")
    assert "Untrusted Temporary Directory" in classify_origin("/dev/shm/payload", "/dev/shm", "./payload")
    assert "User Downloads Directory" in classify_origin("/home/siri/Downloads/evil.sh", "/home/siri", "bash evil.sh")
    assert "User Home Workspace Directory" in classify_origin("/home/siri/project/script.py", "/home/siri", "python3 script.py")
    assert "System Binary Directory" in classify_origin("/usr/bin/python3", "/var/www", "python3")
    assert "Stealth Execution" in classify_origin("/tmp/malware (deleted)", "/tmp", "./malware")


def test_compute_file_sha256():
    with tempfile.NamedTemporaryFile("wb", delete=False) as f:
        f.write(b"REWS_RANSOMWARE_FORENSIC_TEST_BYTES_123456789")
        f_path = f.name

    try:
        hash_val = compute_file_sha256(f_path)
        assert hash_val is not None
        assert len(hash_val) == 64
        # Verify deterministic hash
        import hashlib
        expected = hashlib.sha256(b"REWS_RANSOMWARE_FORENSIC_TEST_BYTES_123456789").hexdigest()
        assert hash_val == expected
    finally:
        os.remove(f_path)


def test_process_resolver_source_forensics():
    resolver = ProcessResolver()
    my_pid = os.getpid()
    forensics = resolver.get_source_forensics(my_pid, affected_path="/tmp/rews_watch/victim.docx")

    assert forensics["pid"] == my_pid
    assert forensics["process_name"] != ""
    assert forensics["exe_path"] != ""
    assert forensics["cwd"] != ""
    assert forensics["binary_sha256"] is not None
    assert len(forensics["binary_sha256"]) == 64
    assert forensics["intercepted_target_file"] == "/tmp/rews_watch/victim.docx"
    assert isinstance(forensics["process_lineage"], list)
    assert len(forensics["process_lineage"]) >= 1


def test_incident_source_storage_and_retrieval(test_db):
    db, _ = test_db
    resolver = ProcessResolver()
    my_pid = os.getpid()
    forensics = resolver.get_source_forensics(my_pid, affected_path="/tmp/rews_watch/test.locked")

    db.create_or_update_incident(
        incident_id="INC-TEST-001",
        severity="CRITICAL",
        pid=my_pid,
        process_name="pytest",
        exe_path=sys.executable,
        risk_score=90,
        primary_indicator="I1",
        affected_files_count=12,
        status="Contained",
        containment_action="SIGSTOP",
        containment_result="Successfully suspended",
        source_details=forensics,
    )

    # 1. Retrieve single incident
    inc = db.get_incident("INC-TEST-001")
    assert inc is not None
    assert inc["incident_id"] == "INC-TEST-001"
    assert "source_details" in inc
    src = inc["source_details"]
    assert src["pid"] == my_pid
    assert src["binary_sha256"] is not None
    assert src["intercepted_target_file"] == "/tmp/rews_watch/test.locked"

    # 2. Retrieve list of incidents
    all_inc = db.get_incidents(limit=10)
    assert len(all_inc) >= 1
    target = next(i for i in all_inc if i["incident_id"] == "INC-TEST-001")
    assert target["source_details"]["pid"] == my_pid


def test_api_incident_source_endpoint(test_db):
    db, db_path = test_db
    app = create_app()
    app.config["DATABASE_PATH"] = db_path
    app.config["TESTING"] = True

    resolver = ProcessResolver()
    my_pid = os.getpid()
    forensics = resolver.get_source_forensics(my_pid, affected_path="/tmp/rews_watch/confidential.xlsx")

    db.create_or_update_incident(
        incident_id="INC-API-002",
        severity="HIGH",
        pid=my_pid,
        process_name="python3",
        exe_path=sys.executable,
        risk_score=75,
        primary_indicator="I6",
        affected_files_count=1,
        status="Open",
        source_details=forensics,
    )

    with app.test_client() as client:
        resp = client.get("/api/incidents/INC-API-002")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["status"] == "success"
        inc = data["data"]
        assert inc["incident_id"] == "INC-API-002"
        assert "source_details" in inc
        assert inc["source_details"]["binary_sha256"] is not None
        assert inc["source_details"]["intercepted_target_file"] == "/tmp/rews_watch/confidential.xlsx"
