"""Tamper-evident audit log: hash-chained, Ed25519-signed JSON Lines with a signed head anchor.

Scheme
  record.hash = SHA-256(prev_hash + "\\n" + canonical JSON of the record without hash/sig)
  record.sig  = Ed25519 signature of record.hash, with a private key that never enters the log volume
  <log>.pub   = the public key (PEM); its fingerprint is printed at broker start-up so it can be pinned
  <log>.head  = signed {seq, hash} of the last record, rewritten after every append

What it detects
  modified record      hash mismatch (and the signature no longer matches if the hash is recomputed)
  re-hashed record     an attacker who edits a record AND recomputes its hash cannot produce a valid signature
  deleted / inserted   seq gap or duplicate, and prev_hash no longer links
  reordered            seq out of order, prev_hash no longer links
  truncated            the signed head names a later seq/hash than the last record left in the file
What it does not
  Someone holding the private key can rewrite history; someone who replaces the log, .pub and .head with a
  fresh key is only caught if the verifier pins the expected key fingerprint (--fingerprint).

CLI
  python -m zerotrust_broker.audit verify <log> [--fingerprint FP]
  python -m zerotrust_broker.audit show <log> [--decision BLOCK] [--run RUN_ID]
  python -m zerotrust_broker.audit export <log> [--format ocsf|ecs] [--out FILE]
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from zerotrust_broker import __version__

GENESIS = "0" * 64
REQUIRED = ("seq", "ts", "run_id", "agent", "tool", "decision", "reason")
DECISIONS = ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")


def canonical(record: dict) -> bytes:
    body = {k: v for k, v in record.items() if k not in ("hash", "sig")}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def chain_hash(prev_hash: str, record: dict) -> str:
    return hashlib.sha256(prev_hash.encode() + b"\n" + canonical(record)).hexdigest()


def fingerprint(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:32]


def _public_pem(public_key: Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def _replace(tmp: Path, target: Path) -> None:
    for _ in range(20):  # Windows refuses os.replace while another process has the file open; retry briefly
        try:
            os.replace(tmp, target)
            return
        except PermissionError:
            time.sleep(0.01)
    raise PermissionError(f"could not replace {target}")


REDACTED = "[redacted credential]"


def scrub(value, secrets: set[str]):
    """Replace every occurrence of a known credential in a record, at any depth."""
    if not secrets:
        return value
    if isinstance(value, str):
        for secret in secrets:
            if secret in value:
                value = value.replace(secret, REDACTED)
        return value
    if isinstance(value, dict):
        return {k: scrub(v, secrets) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub(v, secrets) for v in value]
    return value


class AuditLog:
    def __init__(self, path: Path | None = None, key_path: Path | None = None):
        self.path = Path(path or os.environ.get("ZT_AUDIT_LOG") or "audit/audit.jsonl")
        self.key_path = Path(key_path or os.environ.get("ZT_AUDIT_KEY") or ".zt-keys/audit_ed25519.pem")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._key = self._load_key()
        self.fingerprint = fingerprint(self._key.public_key())
        self.seq, self.prev = 0, GENESIS
        # Returns the credentials that must never reach the log (agent tokens, the broker token).
        self.secrets: Callable[[], set[str]] = lambda: set()
        self._open_chain()

    # ---- keys and chain -------------------------------------------------------------------------------------

    def _load_key(self) -> Ed25519PrivateKey:
        if self.key_path.exists():
            key = serialization.load_pem_private_key(self.key_path.read_bytes(), password=None)
            assert isinstance(key, Ed25519PrivateKey)
            return key
        key = Ed25519PrivateKey.generate()
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        self.key_path.write_bytes(pem)
        try:
            os.chmod(self.key_path, 0o600)
        except OSError:
            pass
        return key

    def _sidecar(self, suffix: str) -> Path:
        return self.path.with_name(self.path.name + suffix)

    def _open_chain(self) -> None:
        pub = self._sidecar(".pub")
        same_key = pub.exists() and pub.read_bytes() == _public_pem(self._key.public_key())
        if self.path.exists() and self.path.stat().st_size > 0:
            if same_key:
                last = self.path.read_text(encoding="utf-8").rstrip("\n").splitlines()[-1]
                record = json.loads(last)
                self.seq, self.prev = record["seq"] + 1, record["hash"]
                return
            # A log signed with another key: keep it intact under a new name and start a fresh chain.
            stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
            for p in [self.path, *self.path.parent.glob(self.path.name + ".*")]:
                p.rename(p.with_name(p.name.replace(self.path.stem, f"{self.path.stem}-{stamp}", 1)))
        pub.write_bytes(_public_pem(self._key.public_key()))
        self.append({"type": "log_start", "run_id": "", "agent": "broker", "tool": "log_start", "decision": "MONITOR",
                     "reason": f"Audit log started. Signing key fingerprint {self.fingerprint}.",
                     "key_fingerprint": self.fingerprint})

    # ---- writing --------------------------------------------------------------------------------------------

    def append(self, fields: dict) -> dict:
        fields = scrub(fields, {s for s in self.secrets() if s and len(s) >= 8})
        with self._lock:
            record = {"seq": self.seq, "ts": dt.datetime.now(dt.UTC).isoformat(timespec="milliseconds"), **fields}
            record["prev_hash"] = self.prev
            record["hash"] = chain_hash(self.prev, record)
            record["sig"] = base64.b64encode(self._key.sign(record["hash"].encode())).decode()
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
            self.seq, self.prev = self.seq + 1, record["hash"]
            self._write_head(record)
            return record

    def _write_head(self, record: dict) -> None:
        head = {"seq": record["seq"], "hash": record["hash"], "key_fingerprint": self.fingerprint}
        head["sig"] = base64.b64encode(self._key.sign(json.dumps(head, sort_keys=True).encode())).decode()
        target = self._sidecar(".head")
        tmp = target.with_name(target.name + ".tmp")  # *.tmp is not copied as a sidecar by `sentinel audit test`
        tmp.write_text(json.dumps(head), encoding="utf-8")
        try:
            _replace(tmp, target)
        except PermissionError as e:
            print(f"audit: head anchor not updated: {e}", file=sys.stderr, flush=True)


# ---- verification -------------------------------------------------------------------------------------------


def verify(log: Path, pubkey: Path | None = None, expected_fp: str | None = None, require_head: bool = True) -> tuple[bool, str]:
    pub_path = pubkey or log.with_name(log.name + ".pub")
    if not pub_path.exists():
        return False, f"public key not found ({pub_path})"
    public_key = serialization.load_pem_public_key(pub_path.read_bytes())
    if not isinstance(public_key, Ed25519PublicKey):
        return False, "public key is not Ed25519"
    fp = fingerprint(public_key)
    if expected_fp and fp != expected_fp:
        return False, f"signing key fingerprint {fp} does not match the pinned {expected_fp}"

    prev, count, last = GENESIS, 0, None
    with log.open(encoding="utf-8") as f:
        for line_no, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                return False, f"line {line_no}: not valid JSON"
            where = f"line {line_no} (seq {record.get('seq')})"
            if record.get("seq") != count:
                return False, f"{where}: expected seq {count}; a record was deleted, inserted or reordered"
            if record.get("prev_hash") != prev:
                return False, f"{where}: prev_hash does not link to the previous record"
            if chain_hash(prev, record) != record.get("hash"):
                return False, f"{where}: content does not match its hash; the record was modified"
            try:
                public_key.verify(base64.b64decode(record.get("sig", "")), record["hash"].encode())
            except (InvalidSignature, ValueError):
                return False, f"{where}: signature invalid; the record was re-hashed or forged"
            missing = [k for k in REQUIRED if k not in record]
            if missing or record["decision"] not in DECISIONS:
                return False, f"{where}: missing {missing} or invalid decision"
            prev, count, last = record["hash"], count + 1, record

    head_path = log.with_name(log.name + ".head")
    if not head_path.exists():
        if require_head:
            return False, "head anchor missing; truncation cannot be ruled out"
        return True, f"OK: {count} records (no head anchor checked)"
    head = json.loads(head_path.read_text(encoding="utf-8"))
    sig = head.pop("sig", "")
    try:
        public_key.verify(base64.b64decode(sig), json.dumps(head, sort_keys=True).encode())
    except (InvalidSignature, ValueError):
        return False, "head anchor signature invalid"
    if last is None or head["seq"] != last["seq"] or head["hash"] != last["hash"]:
        tail = "none" if last is None else last["seq"]
        return False, f"log ends at seq {tail} but the signed head is seq {head['seq']}: records were removed from the end"
    return True, f"OK: {count} records, chain and signatures intact, head anchored at seq {head['seq']} (key {fp})"


# ---- export and view ----------------------------------------------------------------------------------------

_OCSF_DISPOSITION = {"ALLOW": (1, "Allowed"), "MONITOR": (17, "Logged"), "STEP_UP": (14, "Delayed"), "BLOCK": (2, "Blocked")}
_SEVERITY = {"ALLOW": 1, "MONITOR": 2, "STEP_UP": 3, "BLOCK": 4}


def _records(log: Path):
    with log.open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def to_ocsf(r: dict) -> dict:
    disp_id, disp = _OCSF_DISPOSITION.get(r["decision"], (99, "Other"))
    if r["decision"] == "STEP_UP" and r.get("approved"):
        disp_id, disp = 8, "Approved"
    ts = dt.datetime.fromisoformat(r["ts"]).timestamp() * 1000
    return {
        "class_uid": 6003, "class_name": "API Activity", "category_uid": 6, "category_name": "Application Activity",
        "activity_id": 99, "activity_name": "Tool Call", "time": int(ts), "severity_id": _SEVERITY.get(r["decision"], 0),
        "disposition_id": disp_id, "disposition": disp, "status": "Success" if r.get("executed") else "Failure",
        "message": r["reason"],
        "actor": {"user": {"name": r["agent"], "type": "AI agent"}, "session": {"uid": r["run_id"]}},
        "api": {"operation": r["tool"], "request": {"data": r.get("args")}},
        "resources": [{"uid": r.get("resource"), "type": r.get("action"), "data_classification": r.get("classification")}],
        "risk_score": r.get("risk_score"),
        "attacks": [{"technique": {"uid": t.split(":", 1)[1]}} for t in r.get("taxonomy") or [] if t.startswith("ATLAS:")],
        "unmapped": {k: r.get(k) for k in ("signals", "policy_ids", "taxonomy", "trust_score", "remediation", "approved", "seq", "hash")},
        "metadata": {"product": {"name": "ZeroTrust Broker"}, "version": __version__, "uid": r["hash"]},
    }


def to_ecs(r: dict) -> dict:
    return {
        "@timestamp": r["ts"], "event": {"kind": "event", "category": ["iam"], "action": r["tool"],
                                         "outcome": "success" if r.get("executed") else "failure",
                                         "reason": r["reason"], "risk_score": r.get("risk_score"), "sequence": r["seq"]},
        "user": {"name": r["agent"]}, "trace": {"id": r["run_id"]},
        "rule": {"id": ",".join(r.get("policy_ids") or []), "ruleset": "zerotrust", "category": ",".join(r.get("taxonomy") or [])},
        "labels": {"decision": r["decision"], "classification": r.get("classification")},
        "zerotrust": {k: r.get(k) for k in ("args", "resource", "signals", "trust_score", "remediation", "approved", "hash")},
    }


def show(log: Path, decision: str | None = None, run: str | None = None) -> None:
    for r in _records(log):
        if (decision and r["decision"] != decision) or (run and r["run_id"] != run):
            continue
        print(f"#{r['seq']:<5} {r['ts'][11:23]}  {r['agent']:<9} {r['tool']:<22} {r['decision']:<8} run={str(r['run_id'])[:8]}")
        print(f"       {r['reason']}")
        for s in r.get("signals") or []:
            print(f"         - {s}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="zerotrust_broker.audit", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="exit 0 if the log is intact, 1 otherwise")
    v.add_argument("log", type=Path)
    v.add_argument("--pubkey", type=Path)
    v.add_argument("--fingerprint", help="pin the expected signing-key fingerprint")
    v.add_argument("--no-head", action="store_true", help="do not require the head anchor")
    s = sub.add_parser("show", help="human-readable view")
    s.add_argument("log", type=Path)
    s.add_argument("--decision", choices=DECISIONS)
    s.add_argument("--run")
    e = sub.add_parser("export", help="SIEM export as NDJSON")
    e.add_argument("log", type=Path)
    e.add_argument("--format", choices=("ocsf", "ecs"), default="ocsf")
    e.add_argument("--out", type=Path)
    args = parser.parse_args(argv)

    if args.cmd == "verify":
        ok, message = verify(args.log, args.pubkey, args.fingerprint, require_head=not args.no_head)
        print(message if ok else f"TAMPERED: {message}")
        return 0 if ok else 1
    if args.cmd == "show":
        show(args.log, args.decision, args.run)
        return 0
    convert = to_ocsf if args.format == "ocsf" else to_ecs
    out = args.out.open("w", encoding="utf-8") if args.out else sys.stdout
    for record in _records(args.log):
        out.write(json.dumps(convert(record), ensure_ascii=False, default=str) + "\n")
    if args.out:
        out.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
