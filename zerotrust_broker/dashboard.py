"""Real-time SOC dashboard for the ZeroTrust broker's audit log.

    uv run python -m zerotrust_broker.dashboard [--log audit/audit.jsonl] [--port 8300]

Read-only and dependency-free (standard library only). It follows the signed audit log as the broker writes it,
re-verifies the whole chain every few seconds, and serves a single page at http://127.0.0.1:8300. It binds to
localhost by default because records contain tool arguments and outputs.
"""

from __future__ import annotations

import argparse
import json
import os
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from zerotrust_broker.audit import verify

PAGE = Path(__file__).with_name("dashboard.html")
KEEP = 20000  # most recent records held in memory
VERIFY_EVERY = 5.0

FIELDS = ("seq", "ts", "type", "run_id", "agent", "tool", "decision", "reason", "args", "resource", "action",
          "classification", "signals", "policy_ids", "risk_score", "trust_score", "agent_trust", "remediation",
          "approved", "executed", "is_error", "output_preview", "policy_version", "claimed_agent", "inspection",
          "accepted", "hash", "broker_error", "taxonomy")


class LogFollower:
    """Tails the JSONL log incrementally; restarts from the top if the file is rotated or shrinks."""

    def __init__(self, path: Path):
        self.path = path
        self.records: list[dict] = []
        self.offset = 0
        self.integrity = {"ok": None, "message": "not checked yet", "checked_at": None}
        self._lock = threading.Lock()

    def poll(self) -> None:
        try:
            size = self.path.stat().st_size
        except FileNotFoundError:
            return
        with self._lock:
            if size < self.offset:
                self.records, self.offset = [], 0
            if size == self.offset:
                return
            with self.path.open("rb") as f:
                f.seek(self.offset)
                chunk = f.read()
            complete = chunk[: chunk.rfind(b"\n") + 1]  # never parse a half-written line
            self.offset += len(complete)
            for line in complete.decode("utf-8", errors="replace").splitlines():
                if line.strip():
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    self.records.append({k: record[k] for k in FIELDS if k in record})
            del self.records[:-KEEP]

    def check_integrity(self) -> None:
        try:
            ok, message = verify(self.path)
        except Exception as e:  # noqa: BLE001  (a log mid-rotation or unreadable: report, keep serving)
            ok, message = False, f"verification error: {e}"
        self.integrity = {"ok": ok, "message": message, "checked_at": time.time()}

    def since(self, seq: int) -> list[dict]:
        with self._lock:
            return [r for r in self.records if r.get("seq", -1) > seq]


def make_handler(follower: LogFollower):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:  # quiet
            pass

        def _send(self, body: bytes, content_type: str, status: HTTPStatus = HTTPStatus.OK) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            url = urlsplit(self.path)
            if url.path in ("/", "/index.html"):
                self._send(PAGE.read_bytes(), "text/html; charset=utf-8")
            elif url.path == "/api/state":
                follower.poll()
                try:
                    since = int(parse_qs(url.query).get("since", ["-1"])[0])
                except ValueError:
                    since = -1
                body = {"records": follower.since(since), "integrity": follower.integrity,
                        "log": str(follower.path), "now": time.time()}
                self._send(json.dumps(body, default=str).encode(), "application/json")
            else:
                self._send(b"not found", "text/plain", HTTPStatus.NOT_FOUND)

    return Handler


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="zerotrust_broker.dashboard", description="Real-time SOC dashboard")
    parser.add_argument("--log", type=Path, default=Path(os.environ.get("ZT_AUDIT_LOG") or "audit/audit.jsonl"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8300)
    args = parser.parse_args(argv)

    follower = LogFollower(args.log)
    follower.poll()

    def verifier() -> None:
        while True:
            follower.check_integrity()
            time.sleep(VERIFY_EVERY)

    threading.Thread(target=verifier, daemon=True).start()
    server = ThreadingHTTPServer((args.host, args.port), make_handler(follower))
    print(f"SOC dashboard  http://{args.host}:{args.port}  (log {args.log.resolve()})", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
