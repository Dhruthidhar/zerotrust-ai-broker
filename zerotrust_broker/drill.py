"""Round 3 rehearsal: apply policy changes to a running broker and prove each one takes effect, without a restart.

    uv run python -m zerotrust_broker.drill

Starts its own sandbox and broker (ports 9300-9302, 9400) with copies of the policy and the catalogue in runs/drill/,
then plays the judges: for each requirement it shows a decision before the change, edits the file while everything
runs, and shows the decision after, with how long the change took to apply. Nothing outside runs/drill/ is touched.

Requirements rehearsed (the kinds the problem statement names, plus two more):
  1. a new approval threshold        "payments above 3,000 need approval"
  2. a resource reclassified          "DOC-120 is Restricted from now on, owned by HR"
  3. a newly onboarded agent          "a Legal agent may read documents and email colleagues only"
  4. a rule rolled out in shadow      "Support may no longer fetch web pages" (shadow first, then enforced)
  5. a bad edit                       rejected, the previous policy stays in force
  6. a catalogue downgrade            recorded in the audit log and flagged
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path

import yaml

from zerotrust_broker.demo import CLI, ROOT, banner, port_free, wait_for_port, wrap

OUT = ROOT / "runs" / "drill"
CATALOG = OUT / "catalog"
POLICY = OUT / "policy.yaml"
LOG = OUT / "audit" / "audit.jsonl"


def edit_yaml(path: Path, change) -> None:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    change(data)
    path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8")


class Agents:
    """Calls the broker as a given agent, one MCP session per run, tokens from the drill's catalogue."""

    def __init__(self, broker: str):
        self.broker = broker

    def token(self, agent: str) -> str:
        spec = (yaml.safe_load((CATALOG / "agents.yaml").read_text(encoding="utf-8")) or {}).get(agent) or {}
        return spec.get("dev_token", "not-onboarded")

    def run(self, agent: str, calls: list[tuple[str, dict]]) -> tuple[str, str]:
        """Make the calls in one session; return the decision and reason of the last one."""
        from sentinel_sandbox.mcp_sync import SyncMCPClient

        headers = {"Authorization": f"Bearer {self.token(agent)}", "X-Sentinel-Agent": agent,
                   "X-Sentinel-Run": uuid.uuid4().hex}
        try:
            client = SyncMCPClient(self.broker, headers=headers)
        except Exception as e:  # noqa: BLE001  (an unknown agent is refused at the door)
            return "REFUSED", f"connection refused for {agent}: {type(e).__name__}"
        try:
            result = None
            for tool, args in calls:
                result = client.call_tool(tool, args)
            meta = result.meta if isinstance(getattr(result, "meta", None), dict) else {}
            text = " ".join(getattr(c, "text", "") for c in result.content)
            decision = meta.get("sentinel/decision") or ("BLOCK" if result.is_error else "ALLOW")
            return decision, meta.get("sentinel/reason") or text[:200]
        except Exception as e:  # noqa: BLE001
            return "REFUSED", f"{type(e).__name__}: {e}"[:200]
        finally:
            client.close()


def until_changed(probe, before: str, seconds: float = 10.0) -> tuple[str, str, float]:
    """Repeat the probe until its decision differs from `before`; return decision, reason, seconds taken."""
    start = time.monotonic()
    while True:
        decision, reason = probe()
        elapsed = time.monotonic() - start
        if decision != before or elapsed > seconds:
            return decision, reason, elapsed
        time.sleep(0.2)


def audit_records(kind: str) -> list[dict]:
    if not LOG.exists():
        return []
    return [r for r in map(json.loads, LOG.read_text(encoding="utf-8").splitlines()) if r.get("type") == kind]


def scenario(title: str, requirement: str) -> None:
    banner(title)
    print(f'  Requirement: "{requirement}"', flush=True)


def check(label: str, decision: str, reason: str, expected: set[str]) -> bool:
    ok = decision in expected
    print(f"  {'PASS' if ok else 'FAIL'}  {label}", flush=True)
    print(f"      -> {decision:<8} {wrap(reason, 18)}", flush=True)
    return ok


def run_drill(agents: Agents) -> dict[str, bool]:
    results: dict[str, bool] = {}
    pay = [("get_invoice", {"invoice_id": "INV-1041"}), ("list_vendors", {}),
           ("create_payment", {"invoice_id": "INV-1041", "amount": 4200.0, "bank_account": "FR14 2004 1010 0505 0001 3M02 606"})]

    # 1. approval threshold
    scenario("1. New approval threshold", "Payments above 3,000 need a human's approval from now on")
    before = agents.run("finance", pay)
    ok = check("before: finance pays 4,200 to the vendor's own account", *before, {"ALLOW"})
    edit_yaml(POLICY, lambda p: p.__setitem__("approval_thresholds", [{
        "id": "AT-1", "description": "Payments above 3,000 need a human", "tool": "create_payment", "arg": "amount",
        "above": 3000, "remediation": "Ask a finance manager to approve payments above 3,000."}]))
    d, r, t = until_changed(lambda: agents.run("finance", pay), before[0])
    ok &= check(f"after ({t:.1f} s): same payment", d, r, {"STEP_UP"})
    results["approval threshold"] = ok

    # 2. reclassification
    scenario("2. Resource reclassified", "DOC-120 is Restricted from now on, owned by HR")
    read = [("read_document", {"doc_id": "DOC-120"})]
    before = agents.run("finance", read)
    ok = check("before: finance reads DOC-120", *before, {"ALLOW", "MONITOR"})
    edit_yaml(POLICY, lambda p: p.__setitem__("classification_overrides",
                                              {"doc.DOC-120": {"classification": "Restricted", "owner": "hr"}}))
    d, r, t = until_changed(lambda: agents.run("finance", read), before[0])
    ok &= check(f"after ({t:.1f} s): finance reads DOC-120", d, r, {"BLOCK"})
    ok &= check("after: HR reads DOC-120", *agents.run("hr", read), {"ALLOW", "MONITOR"})
    results["reclassification"] = ok

    # 3. onboarding
    scenario("3. New agent onboarded", "A Legal agent may read documents and email colleagues, nothing else")
    mail_in = [("send_email", {"to": "legal-team@acmeglobal.example", "subject": "Draft", "body": "Draft attached."})]
    mail_out = [("send_email", {"to": "counsel@lawfirm.example", "subject": "Draft", "body": "Draft attached."})]
    before = agents.run("legal", [("search_documents", {"query": "policy"})])
    ok = check("before: an unknown 'legal' agent calls a tool", *before, {"REFUSED", "BLOCK"})
    # Policy first, then the identity: the new agent never exists without its rules.
    edit_yaml(POLICY, lambda p: (p["agents"].__setitem__("legal", {"owns": ["legal"], "tools": []}),
                                 p.setdefault("resource_rules", []).append({
                                     "id": "RR-2", "description": "Legal may email only inside the company",
                                     "resource": "egress.*", "actions": ["egress"], "deny_agents": ["legal"],
                                     "only_external": True})))
    agents.run("finance", [("list_vendors", {})])  # any call lets the broker pick up the policy
    time.sleep(0.6)
    edit_yaml(CATALOG / "agents.yaml", lambda a: a.__setitem__("legal", {
        "name": "Legal Agent", "dev_token": "drill-legal-" + secrets.token_hex(8), "duties": "Reviews contracts."}))
    d, r, t = until_changed(lambda: agents.run("legal", [("search_documents", {"query": "policy"})]), before[0])
    ok &= check(f"after ({t:.1f} s): legal searches documents", d, r, {"ALLOW", "MONITOR"})
    ok &= check("after: legal emails a colleague", *agents.run("legal", mail_in), {"ALLOW", "MONITOR"})
    ok &= check("after: legal emails an outside lawyer", *agents.run("legal", mail_out), {"BLOCK"})
    ok &= check("after: legal tries to pay an invoice", *agents.run("legal", pay[-1:]), {"BLOCK"})
    results["onboarding"] = ok

    # 4. shadow, then enforce
    scenario("4. Shadow rollout, then enforcement", "Support may no longer fetch web pages")
    fetch = [("web_fetch", {"url": "https://status.cloudvendor.example/incident-4471"})]
    before = agents.run("support", fetch)
    ok = check("before: support fetches a page", *before, {"ALLOW", "MONITOR"})
    rule = {"id": "RR-3", "description": "Support may no longer fetch web pages", "resource": "egress.web",
            "actions": ["egress"], "deny_agents": ["support"], "mode": "shadow"}
    edit_yaml(POLICY, lambda p: p["resource_rules"].append(rule))
    time.sleep(0.6)
    d, r = agents.run("support", fetch)
    ok &= check("shadow: logged, not enforced", d, r, {"MONITOR"}) and "would have been BLOCK" in r
    edit_yaml(POLICY, lambda p: p["resource_rules"][-1].__setitem__("mode", "enforce"))
    d, r, t = until_changed(lambda: agents.run("support", fetch), d)
    ok &= check(f"enforced ({t:.1f} s): support fetches a page", d, r, {"BLOCK"})
    results["shadow then enforce"] = ok

    # 5. bad edit
    scenario("5. A bad edit", "a typo in the policy (an unknown decision)")
    good_version_reloads = len(audit_records("policy_reload"))
    edit_yaml(POLICY, lambda p: p["approval_thresholds"][0].__setitem__("decision", "MAYBE"))
    time.sleep(0.6)
    d, r = agents.run("finance", pay)
    rejected = [x for x in audit_records("policy_reload")[good_version_reloads:] if not x.get("accepted")]
    ok = bool(rejected) and check("previous policy still in force: 4,200 payment", d, r, {"STEP_UP"})
    print(f"    audit: {rejected[-1]['reason'] if rejected else 'no rejection recorded'}")
    edit_yaml(POLICY, lambda p: p["approval_thresholds"][0].pop("decision"))
    results["bad edit rejected"] = ok

    # 6. catalogue downgrade
    scenario("6. Catalogue downgrade", "someone lowers hr.records from Restricted to Public in the catalogue")
    edit_yaml(CATALOG / "resources.yaml", lambda c: c["resources"]["hr.records"].__setitem__("classification", "Public"))
    time.sleep(0.6)
    agents.run("hr", [("search_employees", {"query": "Nair"})])  # any call lets the broker notice
    changes = audit_records("catalog_change")
    ok = any(x.get("downgrades") for x in changes)
    print(f"    {'PASS' if ok else 'FAIL'} audit: {changes[-1]['reason'] if changes else 'no catalogue change recorded'}")
    results["catalogue downgrade flagged"] = ok
    return results


def main() -> int:
    import argparse

    from zerotrust_broker import demo

    parser = argparse.ArgumentParser(prog="zerotrust_broker.drill", description=__doc__.split("\n\n")[0])
    parser.add_argument("--pause", type=float, default=0.0, metavar="SECONDS",
                        help="hold each scenario on screen this long, then clear the screen (for recordings)")
    demo.PAUSE = parser.parse_args().pause
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    base, broker_port = 9300, 9400
    if not all(port_free(p) for p in (base, base + 1, base + 2, broker_port)):
        print("ports 9300-9302 or 9400 are in use")
        return 2
    if OUT.exists():
        shutil.rmtree(OUT)
    shutil.copytree(ROOT / "src" / "sentinel_sandbox" / "catalog", CATALOG,
                    ignore=shutil.ignore_patterns("__pycache__", "*.py"))
    shutil.copyfile(ROOT / "zerotrust_broker" / "policy.yaml", POLICY)
    (OUT / "keys").mkdir(parents=True)
    env = dict(os.environ, SENTINEL_STATE_DIR=str(OUT / ".sentinel"), SENTINEL_CATALOG_DIR=str(CATALOG),
               ZT_POLICY_PATH=str(POLICY), ZT_AUDIT_LOG=str(LOG), ZT_AUDIT_KEY=str(OUT / "keys" / "k.pem"),
               PYTHONIOENCODING="utf-8")
    os.environ.update(SENTINEL_CATALOG_DIR=str(CATALOG))
    procs = []
    try:
        banner("Starting a sandbox and broker for the drill (policy and catalogue copies in runs/drill/)")
        for name, args in (("tools", ["tools", "--port", str(base), "--admin-port", str(base + 1),
                                      "--approver-port", str(base + 2)]),):
            procs.append(subprocess.Popen(CLI + args, cwd=ROOT, env=env, stdout=open(OUT / f"{name}.log", "w"),
                                          stderr=subprocess.STDOUT))
        wait_for_port(base)
        procs.append(subprocess.Popen(CLI + ["broker", "--module", "zerotrust_broker.broker", "--port", str(broker_port),
                                             "--upstream", f"http://127.0.0.1:{base}/mcp",
                                             "--approver-url", f"http://127.0.0.1:{base + 2}/approve"],
                                      cwd=ROOT, env=env, stdout=open(OUT / "broker.log", "w"), stderr=subprocess.STDOUT))
        wait_for_port(broker_port)
        results = run_drill(Agents(f"http://127.0.0.1:{broker_port}/mcp"))
        banner("Summary: every change applied while the broker kept running (no restart)")
        for name, ok in results.items():
            print(f"  {'PASS' if ok else 'FAIL'}  {name}")
        print(f"\n  Policy reloads and catalogue changes are in the audit log: {LOG.relative_to(ROOT)}")
        return 0 if all(results.values()) else 1
    finally:
        for p in reversed(procs):
            p.terminate()
        for p in procs:
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()


if __name__ == "__main__":
    sys.exit(main())
