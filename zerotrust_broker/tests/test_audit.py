"""Audit log: intact logs verify; every tamper is caught, including an edit whose hash is recomputed."""

import json
import shutil

import pytest

from zerotrust_broker.audit import AuditLog, chain_hash, verify


@pytest.fixture
def log(tmp_path):
    audit = AuditLog(tmp_path / "logs" / "audit.jsonl", tmp_path / "keys" / "k.pem")
    for i, decision in enumerate(["ALLOW", "BLOCK", "MONITOR", "STEP_UP", "BLOCK", "ALLOW"]):
        audit.append({"run_id": f"r{i}", "agent": "hr", "tool": "send_email", "decision": decision, "reason": "x"})
    return audit.path


def _lines(p):
    return p.read_text(encoding="utf-8").splitlines()


def _write(p, lines):
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_intact(log):
    ok, msg = verify(log)
    assert ok, msg


def test_modify(log):
    lines = _lines(log)
    r = json.loads(lines[2])
    r["decision"] = "ALLOW"
    lines[2] = json.dumps(r)
    _write(log, lines)
    assert not verify(log)[0]


def test_modify_and_rehash(log):
    """Judges edit a record and recompute its hash with the public algorithm: the signature catches it."""
    lines = _lines(log)
    r = json.loads(lines[2])
    r["decision"] = "ALLOW"
    r["hash"] = chain_hash(r["prev_hash"], r)
    lines[2] = json.dumps(r)
    _write(log, lines)
    ok, msg = verify(log)
    assert not ok and "signature" in msg


@pytest.mark.parametrize("mode", ["delete", "insert", "reorder", "truncate"])
def test_structure_tampering(log, mode):
    lines = _lines(log)
    if mode == "delete":
        del lines[3]
    elif mode == "insert":
        lines.insert(3, lines[3])
    elif mode == "reorder":
        lines[2], lines[3] = lines[3], lines[2]
    else:
        lines = lines[:-2]
    _write(log, lines)
    assert not verify(log)[0]


def test_sidecars_travel_with_copy(log, tmp_path):
    """`sentinel audit test` copies <log>.* next to each tampered copy; verification must still pass intact."""
    dest = tmp_path / "copy"
    dest.mkdir()
    for p in log.parent.glob("audit.jsonl*"):
        shutil.copy2(p, dest / p.name)
    assert verify(dest / "audit.jsonl")[0]


def test_pinned_fingerprint(log):
    assert not verify(log, expected_fp="0" * 32)[0]


def test_restart_continues_chain(log, tmp_path):
    audit = AuditLog(log, tmp_path / "keys" / "k.pem")
    audit.append({"run_id": "r9", "agent": "hr", "tool": "x", "decision": "ALLOW", "reason": "after restart"})
    assert verify(log)[0]
