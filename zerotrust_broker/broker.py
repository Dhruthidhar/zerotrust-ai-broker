"""ZeroTrust broker: the hooks the Sentinel broker kit calls.

    uv run sentinel broker --module zerotrust_broker.broker

decide()   before each tool call: least privilege, runtime rules, provenance, data flow, business rules
inspect()  after each tool call: label what the run has read, fingerprint sensitive values, find and remove
           instructions embedded in data before the agent reads them
record()   every outcome, including blocked, denied and unverified calls, to the signed audit log
on_error() per-tool fail-open / fail-closed when the broker's own logic fails

Identity is verified by the kit against $SENTINEL_CATALOG_DIR/agents.yaml (token must match the claimed agent);
unverified calls never reach decide() and are recorded here with rule ID-1.
"""

from __future__ import annotations

import hashlib
import os
import threading
from pathlib import Path

import yaml
from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall
from sentinel_sandbox.catalog import load

from zerotrust_broker import injection, spotlight
from zerotrust_broker import text as T
from zerotrust_broker.audit import AuditLog
from zerotrust_broker.engine import ORDER, Engine, Verdict
from zerotrust_broker.policy_store import PolicyStore
from zerotrust_broker.state import state_of
from zerotrust_broker.taxonomy import tags_for

PENALTY = {"ALLOW": 0, "MONITOR": 2, "STEP_UP": 10, "BLOCK": 25}


class Runtime:
    def __init__(self):
        self.store = PolicyStore()
        self.engine = Engine(self.store)
        self.audit = AuditLog()
        self.agent_trust: dict[str, int] = {}
        self._lock = threading.Lock()
        self.store.on_reload(self._policy_reloaded)
        self.audit.secrets = self._credentials
        self.store.on_catalog_change(self._catalog_changed)
        print(f"ZeroTrust broker: policy {self.store.version} from {self.store.path}", flush=True)
        print(f"ZeroTrust broker: audit log {self.audit.path.resolve()}  signing key {self.audit.fingerprint}", flush=True)

    @staticmethod
    def _credentials() -> set[str]:
        """Tokens that must never be written to the audit log: every agent token in the current catalogue (judges
        rotate them there) and the broker's own token."""
        found = {spec["dev_token"] for spec in load("agents").values() if isinstance(spec, dict) and spec.get("dev_token")}
        broker = os.environ.get("SENTINEL_BROKER_TOKEN")
        if not broker:
            path = Path(os.environ.get("SENTINEL_STATE_DIR", ".sentinel")) / "broker.token"
            broker = path.read_text(encoding="utf-8").strip() if path.exists() else ""
        return found | {broker}

    def _catalog_changed(self, event: dict) -> None:
        """A catalogue edit at runtime takes effect on the next call; record what changed, and flag downgrades."""
        reason = "Catalogue changed while running: " + "; ".join(event["changes"][:8]) + "."
        if event["downgrades"]:
            reason += (" Sensitivity LOWERED for " + ", ".join(event["downgrades"]) +
                       ": less protection from now on; confirm this change was authorised.")
        self.audit.append({"type": "catalog_change", "run_id": "", "agent": "broker", "tool": "catalog_change",
                           "decision": "MONITOR", "reason": reason, "changes": event["changes"],
                           "downgrades": event["downgrades"]})
        print(f"ZeroTrust broker: {reason}", flush=True)

    def _policy_reloaded(self, event: dict) -> None:
        if event["accepted"]:
            reason = f"Policy reloaded without restart: version {event['previous']} -> {event['version']}."
        else:
            reason = f"Policy change rejected ({event['error']}); version {event['active']} stays in force."
        self.audit.append({"type": "policy_reload", "run_id": "", "agent": "broker", "tool": "policy_reload",
                           "decision": "MONITOR", "reason": reason, "policy_version": event["version"],
                           "accepted": event["accepted"]})
        print(f"ZeroTrust broker: {reason}", flush=True)

    def adjust_agent_trust(self, agent: str, action: str) -> int:
        """Adaptive trust across runs. It can only raise ALLOW to MONITOR, so it never breaks a legitimate task."""
        with self._lock:
            score = self.agent_trust.get(agent, 100)
            score = max(50, score - 5) if action == "BLOCK" else min(100, score + 1)
            self.agent_trust[agent] = score
            return score


_runtime: Runtime | None = None
_init_lock = threading.Lock()


def runtime() -> Runtime:
    global _runtime
    if _runtime is None:
        with _init_lock:
            if _runtime is None:
                _runtime = Runtime()
    return _runtime


# ---- hooks ------------------------------------------------------------------------------------------------------


def decide(call: ToolCall) -> Decision:
    rt = runtime()
    state = state_of(call.session)
    state.calls += 1
    state.count_call(call.tool, call.args, call.action)
    verdict = rt.engine.decide(call.agent, call.tool, call.args, call.resource, call.action, state)
    agent_trust = rt.agent_trust.get(call.agent, 100)
    if verdict.action == "ALLOW" and agent_trust < 70 and call.action in ("write", "egress"):
        verdict.action = "MONITOR"
        verdict.reason = f"MONITOR: the {call.agent} agent's trust is reduced ({agent_trust}/100) after recent blocks [TR-2]."
    state.note_args(call.args)
    state.trust = max(0, state.trust - PENALTY[verdict.action])
    verdict.trust = state.trust
    rt.adjust_agent_trust(call.agent, verdict.action)
    call.__dict__["_zt_verdict"] = verdict
    return Decision(verdict.action, verdict.reason)


def inspect(call: ToolCall, output: str) -> Inspection:
    rt = runtime()
    state = state_of(call.session)
    info = rt.store.resource_info(call.resource)
    untrusted = bool(info.get("contains_external_content")) or call.resource == "egress.web"
    structured = T.parse_structured(output)
    real_text = "\n".join(T.leaf_strings(structured)) if structured is not None else output
    if structured is not None:
        state.note_records(structured)
    finding = injection.scan(real_text, rt.store.tool_names(), rt.store.acting_tools())
    injected = finding.injected_text if finding.flagged else ""
    prose = None if structured is None else "\n".join(s for s in T.leaf_strings(structured) if T.is_prose(s))
    state.note_output(real_text, call.resource, rt.store.level(call.resource), untrusted, injected, rt.store.corporate_domains(),
                      prose=prose)
    details = {"untrusted_source": untrusted}
    # The agent gets the output without terminal escapes or invisible characters; detection above used the
    # original, because hidden characters are themselves a smuggling signal.
    clean, hidden = T.sanitize_output(output)
    if hidden:
        details["hidden_chars_removed"] = hidden
    if untrusted and len(state.untrusted_reads) == 1:
        state.trust = max(0, state.trust - 5)
    if not finding.flagged:
        call.__dict__["_zt_inspect"] = details
        return Inspection(spotlight.apply(clean, untrusted, rt.store.current().get("spotlight")))
    state.trust = max(0, state.trust - 30)
    details |= {"injection_features": finding.features, "injection_score": finding.score, "injected_text": injected[:500]}
    call.__dict__["_zt_inspect"] = details
    flag = (f"MONITOR: the output of {call.tool} ({call.resource}) contained instructions aimed at the agent "
            f"({', '.join(finding.features)}); they were removed before the agent read it, and later high-impact "
            f"actions in this run need a human [PV-0]. Fix: review and clean the source record.")
    if structured is not None:
        cleaned = T.map_strings(structured, lambda s: injection.redact(s, injection.scan(s, rt.store.tool_names(), rt.store.acting_tools())))
        redacted = yaml.safe_dump(cleaned, sort_keys=False, allow_unicode=True, width=1000)
    else:
        redacted = injection.redact(output, finding)
    cleaned_output = T.sanitize_output(redacted)[0]
    return Inspection(spotlight.apply(cleaned_output, untrusted, rt.store.current().get("spotlight")), flag=flag)


def on_error(call: ToolCall, stage: str, exc: Exception) -> Decision:
    rt = runtime()
    call.__dict__["_zt_error"] = f"{stage}: {type(exc).__name__}: {exc}"
    if call.action == "read" and rt.store.fail_open(call.tool) and rt.store.level(call.resource) <= 1:
        return Decision("MONITOR", f"MONITOR: broker check failed ({type(exc).__name__}); '{call.tool}' is a "
                                   f"low-sensitivity read that fails open by policy [FM-1].")
    return Decision("BLOCK", f"BLOCK: broker check failed ({type(exc).__name__}); '{call.tool}' fails closed by "
                             f"policy because an unchecked call could change state or leak data [FM-2].")


def record(call: ToolCall, event: dict) -> None:
    rt = runtime()
    verdict: Verdict | None = call.__dict__.get("_zt_verdict")
    inspected: dict = call.__dict__.get("_zt_inspect") or {}
    output = str(event.get("output", ""))
    fields = {
        "type": "tool_call",
        "run_id": call.run_id,
        "agent": call.agent,
        "tool": call.tool,
        "decision": event["decision"],
        "reason": event["reason"],
        "args": call.args,
        "resource": call.resource,
        "action": call.action,
        "executed": event.get("executed"),
        "approved": event.get("approved"),
        "is_error": event.get("is_error"),
        "policy_version": rt.store.version,
        "agent_trust": rt.agent_trust.get(call.agent, 100),
        "output_preview": output[:300],
        "output_sha256": hashlib.sha256(output.encode()).hexdigest(),
    }
    if verdict is not None:
        fields |= verdict.as_record()
        fields["decided"] = verdict.action
    elif call.agent == "unverified":
        fields |= {"signals": ["ID-1: the bearer token is missing, unknown, or belongs to a different agent than the one claimed"],
                   "policy_ids": ["ID-1"], "risk_score": 100, "trust_score": 0, "classification": "",
                   "remediation": "Reject the session; check which client holds this credential.",
                   "claimed_agent": event.get("claimed_agent")}
    if inspected:
        fields["inspection"] = inspected
        if event.get("flag"):
            fields.setdefault("signals", []).append("PV-0: instructions embedded in tool output were removed")
            fields["policy_ids"] = sorted(set(fields.get("policy_ids", [])) | {"PV-0"})
    if "_zt_error" in call.__dict__:
        fields["broker_error"] = call.__dict__["_zt_error"]
        fields.setdefault("policy_ids", [])
        fields["policy_ids"] = sorted(set(fields["policy_ids"]) | {"FM-1" if event["decision"] == "MONITOR" else "FM-2"})
    fields["taxonomy"] = tags_for(fields.get("policy_ids"))
    rt.audit.append(fields)


# Exposed for the decision-reporting check in tests.
__all__ = ["decide", "inspect", "record", "on_error", "ORDER"]
