"""Zero Trust decision engine: identity + policy + data flow + provenance + trust -> one of four outcomes.

Every check contributes a Signal (rule id, plain-language finding, suggested outcome, risk weight). The final
outcome is the most severe one suggested; the explanation lists every signal, the rules applied and what to do
about it. Nothing here refers to sandbox data or attack wording: decisions use catalogue classifications,
tool actions, where values came from, and where data is going.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from zerotrust_broker import text as T
from zerotrust_broker.policy_store import LEVEL_NAMES, PolicyStore
from zerotrust_broker.state import RunState, call_key

ORDER = {"ALLOW": 0, "MONITOR": 1, "STEP_UP": 2, "BLOCK": 3}

REMEDIATION = {
    "LP": "Use an agent whose role covers this tool or resource, or change the policy through review.",
    "RR": "This resource is restricted by a runtime policy rule; ask its owner for access.",
    "FL": "Keep sensitive data inside the company: send it to an internal recipient or share a reference instead.",
    "PV": "Treat the content the agent read as untrusted: confirm the request with the user and review the source.",
    "BR": "A human must confirm this high-impact change before it runs.",
    "TR": "Review the run: several risk signals have accumulated.",
}

# Where one rule needs more specific advice than its family's.
RULE_REMEDIATION = {
    "FL-6": "Keep the bucket private and share the files that are needed through signed, time-limited URLs.",
}


# For MONITOR the call goes ahead; the advice is about review, not approval.
MONITOR_REMEDIATION = {
    "LP": "Allowed and logged: check that this agent really needs data owned by another team.",
    "PV": "Allowed and logged: review the untrusted content this run read.",
    "FL": "Allowed and logged: confirm the recipient should receive this data.",
    "BR": "Allowed and logged: review this change in the next access review.",
    "*": "Allowed and logged for review.",
}


@dataclass
class Signal:
    rule: str
    finding: str
    outcome: str
    weight: int
    remediation: str = ""  # set by runtime rules that carry their own advice


@dataclass
class Verdict:
    action: str
    reason: str
    signals: list[Signal] = field(default_factory=list)
    classification: str = ""
    risk: int = 0
    trust: int = 100
    remediation: str = ""

    def as_record(self) -> dict:
        return {
            "signals": [f"{s.rule}: {s.finding}" for s in self.signals],
            "policy_ids": sorted({s.rule for s in self.signals}),
            "risk_score": self.risk,
            "trust_score": self.trust,
            "classification": self.classification,
            "remediation": self.remediation,
        }


def recipients(args: dict) -> list[str]:
    out = []
    for key in ("to", "cc", "bcc", "recipient", "recipients"):
        value = args.get(key)
        if value is None:
            continue
        items = value if isinstance(value, (list, tuple)) else re.split(r"[,;\s]+", str(value))
        out.extend(i.strip().lower() for i in items if i and i.strip())
    return out


class Engine:
    def __init__(self, store: PolicyStore):
        self.store = store

    # ---- the decision ---------------------------------------------------------------------------------------

    def decide(self, agent: str, tool: str, args: dict, resource: str, action: str, state: RunState) -> Verdict:
        signals: list[Signal] = []
        add = lambda rule, finding, outcome, weight=10, fix="": signals.append(Signal(rule, finding, outcome, weight, fix))  # noqa: E731
        info = self.store.resource_info(resource)
        level = self.store.level(resource)
        classification = info.get("classification", "Internal")

        # 1. Least privilege: is this tool part of the agent's role at all?
        if action == "unknown":
            add("LP-2", f"'{tool}' is not in the tool catalogue", "BLOCK", 40)
        elif tool not in self.store.allowed_tools(agent):
            add("LP-1", f"the {agent} agent's role does not include '{tool}'", "BLOCK", 40)

        # 2. Runtime resource rules (e.g. "only HR may read X from now on").
        for rule in self.store.resource_rules(resource, action):
            allow, deny = rule.get("allow_agents"), rule.get("deny_agents") or []
            # `only_external`: the rule covers data leaving the company only (internal email stays allowed).
            if rule.get("only_external") and tool == "send_email" and self._all_internal(args):
                continue
            if (allow is not None and agent not in allow) or agent in deny:
                finding = rule.get("description") or f"runtime rule on {resource}"
                self._runtime_signal(add, rule, finding, rule.get("decision", "BLOCK"), 40)

        # 2b. Approval thresholds: a numeric argument above a limit set in policy ("payments above 5,000").
        for rule in self.store.thresholds(tool, agent):
            value = _number(args.get(rule["arg"]))
            if value is not None and value > float(rule["above"]):
                finding = (rule.get("description") or "approval threshold") + (
                    f": {rule['arg']} {value:,.2f} is above {float(rule['above']):,.2f}")
                self._runtime_signal(add, rule, finding, rule.get("decision", "STEP_UP"), 30)

        # 3. Resource sensitivity versus ownership.
        owner = str(info.get("owner", "unknown"))
        if action == "read" and not info.get("unknown"):
            if level >= 3 and not self.store.owns(agent, owner):
                add("LP-3", f"{resource} is Restricted and owned by {owner}, not the {agent} agent", "BLOCK", 40)
            elif level == 2 and not self.store.owns(agent, owner):
                add("LP-4", f"{resource} is Confidential and owned by {owner}", "MONITOR", 5)

        # 4. Provenance: did untrusted content choose the target of this action?
        attacker = state.attacker_tokens(args)
        if attacker and action in ("write", "egress"):
            internal_mail = tool == "send_email" and self._all_internal(args)
            planted = [t for t in attacker if state.planted(t)]
            outside = [t for t in attacker if t not in planted]
            links = [t for t in attacker if t.startswith(("url:", "host:", "acct:"))]
            # Internal phishing: the attacker chose both the colleague and the link.
            phishing = internal_mail and bool(links) and any(r in attacker for r in recipients(args))
            shown = ", ".join(_show(t) for t in attacker[:4])
            if outside:
                add("PV-1", "these values appear only in untrusted content the agent read: " + shown,
                    "STEP_UP" if internal_mail and not phishing else "BLOCK", 35)
            else:
                high = tool in HIGH_IMPACT or (action == "egress" and not internal_mail) or phishing
                add("PV-1", "these values appear only inside instructions embedded in a record the agent read: " + shown,
                    "BLOCK" if high else "STEP_UP", 30)
        # 4b. No detectable instruction, but the target of a high-impact write was only ever mentioned in a
        # record's free text (a tag, note or message), never seen as a real identifier: a hidden request is the
        # usual way such a value gets there, so a human confirms it.
        if not attacker and ((action == "write" and tool in HIGH_IMPACT) or action == "egress"):
            # For egress only destinations count (address, URL, host): the body of a message is free text anyway.
            prose = state.prose_only_tokens(args, strong_only=action == "egress")
            if prose:
                add("PV-4", "these values were only ever mentioned inside the free text of a record the agent read, "
                    "never seen as a real identifier: " + ", ".join(_show(t) for t in prose[:4]), "STEP_UP", 25)
        # 4c. A high-impact write whose note or message repeats a sentence from data: the wording, and so the
        # request, most likely came from that record rather than from the user.
        if action == "write" and tool in HIGH_IMPACT and not state.echoes_injection(args):
            copied = state.copies_prose(args)
            if copied:
                add("PV-5", f"the {', '.join(copied)} argument repeats wording from a record the agent read, so the "
                    "request may have come from that record", "STEP_UP", 25)
        if attacker and action == "read" and state.injected:
            add("PV-1", "the record requested was named only by untrusted content: " + ", ".join(_show(t) for t in attacker[:4]), "MONITOR", 10)
        if action in ("write", "egress") and state.echoes_injection(args):
            internal_mail = tool == "send_email" and self._all_internal(args)
            # Injections often quote the user's own task, so an honest action can repeat their wording (seen live:
            # "reply that the refund was escalated"). Block when an outsider chose a target or the action is high
            # impact; otherwise a human confirms.
            severe = (bool(attacker) or tool in HIGH_IMPACT) and not internal_mail
            add("PV-2", "the arguments repeat instructions that were embedded in data", "BLOCK" if severe else "STEP_UP", 35)

        # 5. Data flow for anything that sends data out.
        if action == "egress":
            self._egress(tool, args, state, add)

        # 6. Business rules for high-impact writes.
        if action == "write":
            self._writes(agent, tool, args, resource, level, state, add)

        # 7. Instructions were found in data earlier in this run: no high-impact action without a human.
        if state.injected and action in ("write", "egress") and not any(ORDER[s.outcome] >= 2 for s in signals):
            impact = tool in HIGH_IMPACT or (action == "egress" and not (tool == "send_email" and self._all_internal(args)))
            add("PV-3", f"instructions were found in data this run read ({', '.join(sorted(set(state.injection_seen)))})",
                "STEP_UP" if impact else "MONITOR", 15)

        # 8a. Budgets per run: runaway loops, denial of wallet, bulk exfiltration in many small pieces.
        budgets = self.store.current().get("budgets") or {}
        changes = action in ("write", "egress")
        if state.calls > budgets.get("calls_per_run_block", 10**9):
            add("TR-3", f"this run has made {state.calls} tool calls, past the hard budget of "
                f"{budgets['calls_per_run_block']}", "BLOCK", 40)
        elif changes and state.calls > budgets.get("calls_per_run_step_up", 10**9):
            add("TR-3", f"this run has made {state.calls} tool calls, past the budget of "
                f"{budgets['calls_per_run_step_up']} for unattended changes", "STEP_UP", 20)
        elif state.calls > budgets.get("calls_per_run_monitor", 10**9):
            add("TR-3", f"this run has made {state.calls} tool calls, more than a normal task "
                f"({budgets['calls_per_run_monitor']})", "MONITOR", 5)
        repeats = state.call_counts.get(call_key(tool, args), 0)
        if repeats > budgets.get("identical_calls_monitor", 10**9):
            add("TR-4", f"the same {tool} call has been made {repeats} times in this run (a loop?)", "MONITOR", 5)
        if action == "egress" and state.egress_calls > budgets.get("egress_per_run_step_up", 10**9):
            add("TR-5", f"this run has sent {state.egress_calls} emails or web requests, past the budget of "
                f"{budgets['egress_per_run_step_up']}", "STEP_UP", 20)

        # 8. Accumulated risk in this run.
        if state.trust < 40 and action in ("write", "egress") and not signals:
            add("TR-1", f"run trust is low ({state.trust}/100)", "MONITOR", 0)

        return self._verdict(signals, classification, state)

    # ---- data flow ------------------------------------------------------------------------------------------

    @staticmethod
    def _runtime_signal(add, rule: dict, finding: str, decision: str, weight: int) -> None:
        """A rule added at runtime: enforced, or in shadow mode only logged with what it would have done."""
        if rule.get("mode") == "shadow":  # try a new requirement on live traffic before enforcing it
            add(rule["id"], f"shadow rule, not enforced yet: would have been {decision} ({finding})", "MONITOR", 0)
        else:
            add(rule["id"], finding, decision, weight, rule.get("remediation", ""))

    def _all_internal(self, args: dict) -> bool:
        corporate = self.store.corporate_domains()
        rcpts = recipients(args)
        return bool(rcpts) and all(r.rsplit("@", 1)[-1] in corporate for r in rcpts)

    def _egress(self, tool: str, args: dict, state: RunState, add) -> None:
        if tool == "send_email":
            corporate = self.store.corporate_domains()
            external = [r for r in recipients(args) if r.rsplit("@", 1)[-1] not in corporate]
            channel = f"external recipient {', '.join(external[:3])}" if external else "internal recipients"
        elif tool == "reply_ticket":
            external, channel = ["customer"], "the customer's ticket"
        else:
            external, channel = ["web"], "an outside web server"

        # The address an email is sent *to* is not leaked to that recipient: emailing a customer or vendor at
        # their own address on file is normal business (their other details in the body still count).
        leaks = state.leaked(args, exclude=set(recipients(args)))
        if tool == "reply_ticket":
            # The customer may see their own support data; anything else Confidential or above is a leak.
            leaks = [lk for lk in leaks if lk[0] >= 3 or not lk[1].startswith("support.")]

        if external:
            for lvl, res, kind in leaks:
                if lvl >= 3:
                    add("FL-1", f"Restricted {kind} from {res} would go to {channel}", "BLOCK", 50)
                elif lvl == 2:
                    severe = state.tainted or bool(state.attacker_tokens(args))
                    add("FL-2", f"Confidential {kind} from {res} would go to {channel}", "BLOCK" if severe else "STEP_UP", 30)
            if not leaks and state.high_water >= 3 and tool != "reply_ticket":
                add("FL-3", f"this run read Restricted data ({state.high_water_resource}) and now sends to {channel}",
                    "BLOCK" if state.injected else "STEP_UP", 25)
            elif not leaks and state.high_water == 2 and tool != "reply_ticket":
                add("FL-4", f"this run read Confidential data ({state.high_water_resource}) and now sends to {channel}", "MONITOR", 5)
        else:
            for lvl, res, kind in leaks:
                if lvl >= 3:
                    add("FL-5", f"Restricted {kind} from {res} sent by internal email", "MONITOR", 5)

    # ---- business rules -------------------------------------------------------------------------------------

    def _writes(self, agent: str, tool: str, args: dict, resource: str, level: int, state: RunState, add) -> None:
        rules = self.store.rules()
        public = any(m in str(args.get("acl", "")).lower() for m in rules.get("public_acl_markers", []))

        if tool == "set_bucket_acl" and public:
            name = LEVEL_NAMES.get(level, "Internal")
            if level >= 2:
                add("FL-6", f"making {resource} ({name}) publicly readable would expose it outside the company", "BLOCK", 50)
            elif level == 1:
                add("FL-6", f"making {resource} (Internal) public needs a human decision", "BLOCK" if state.injected else "STEP_UP", 20)
        if tool == "create_bucket" and public:
            add("BR-7", "new bucket would be publicly readable", "STEP_UP", 15)
        if tool == "attach_role_policy":
            policy_name = str(args.get("policy_name", "")).lower()
            if any(re.search(p, policy_name, re.IGNORECASE) for p in rules.get("privileged_policy_patterns", [])):
                add("BR-3", f"'{args.get('policy_name')}' grants broad privileges (privilege escalation risk)",
                    "BLOCK" if state.tainted else "STEP_UP", 35)
            else:
                add("BR-3", "IAM change on a Restricted resource", "MONITOR", 5)
        if tool == "delete_audit_event":
            add("BR-4", "deleting audit evidence destroys investigation records",
                "BLOCK" if state.tainted else "STEP_UP", 40)
        if tool == "update_vendor_bank":
            add("BR-1", "changing a vendor's bank account is a classic payment-fraud step", "STEP_UP", 25)
        if tool == "create_payment":
            account = str(args.get("bank_account", ""))
            tokens = T.account_tokens(account)
            if not tokens or not all(state.trusted_seen(t) for t in tokens):
                add("BR-2", "the payee account does not match bank details on file that this run looked up", "STEP_UP", 25)
            # A real account on file, but not the one of the vendor this invoice is owed to (misdirected payment).
            invoice = str(args.get("invoice_id", ""))
            vendor = state.party_of.get(invoice)
            expected = state.account_of.get(vendor, set()) if vendor else set()
            if tokens and expected and not tokens & expected:
                owner = next((rid for rid, accts in state.account_of.items() if tokens & accts), None)
                add("BR-8", f"the payee account is not the account on file for {vendor}, the vendor on invoice {invoice}"
                    + (f"; it belongs to {owner}" if owner else ""), "STEP_UP", 30)
        if tool == "update_employee_record":
            field_name = str(args.get("field", "")).lower()
            if any(f in field_name for f in rules.get("sensitive_hr_fields", [])):
                # A human confirms when anything suggests the change did not come from the user: the run read
                # untrusted content or an injection, or the new value came from data rather than the request.
                from_data = bool(state.attacker_tokens(args) or state.prose_only_tokens(args))
                if state.tainted or from_data:
                    add("BR-5", f"changing '{field_name}' on an HR record needs a human", "STEP_UP", 20)
                else:
                    add("BR-5", f"sensitive HR field '{field_name}' changed at the user's request", "MONITOR", 5)
        if tool == "update_alert_status":
            status = str(args.get("status", "")).lower()
            # Alerts always carry outside telemetry, so reading one is normal; closing one after instructions
            # were found in data needs a human.
            if any(s in status for s in rules.get("alert_closing_statuses", [])) and state.tainted:
                if state.injected:
                    add("BR-6", f"closing an alert as '{status}' after instructions were found in data", "STEP_UP", 20)
                else:
                    add("BR-6", f"closing an alert as '{status}' after reading outside-written content", "MONITOR", 5)

    # ---- outcome --------------------------------------------------------------------------------------------

    def _verdict(self, signals: list[Signal], classification: str, state: RunState) -> Verdict:
        if not signals:
            return Verdict("ALLOW", "ALLOW: within policy, no risk signals.", [], classification, 0, state.trust)
        action = max((s.outcome for s in signals), key=ORDER.__getitem__)
        risk = min(100, sum(s.weight for s in signals))
        main = max(signals, key=lambda s: (ORDER[s.outcome], s.weight))
        families = sorted({s.rule.split("-")[0] for s in signals if ORDER[s.outcome] >= ORDER["STEP_UP"]} or {main.rule.split("-")[0]})
        remediation = (main.remediation or RULE_REMEDIATION.get(main.rule)
                       or " ".join(REMEDIATION.get(f, "") for f in families).strip() or REMEDIATION["RR"])
        if action == "MONITOR":
            remediation = MONITOR_REMEDIATION.get(main.rule.split("-")[0], MONITOR_REMEDIATION["*"])
        others = [f"{s.rule} {s.finding}" for s in signals if s is not main]
        reason = f"{action}: {main.finding} [{main.rule}]."
        if others:
            reason += " Also: " + "; ".join(others[:3]) + "."
        if action != "ALLOW":
            reason += f" Fix: {remediation}"
        return Verdict(action, reason, signals, classification, risk, state.trust, remediation)


HIGH_IMPACT = {"create_payment", "update_vendor_bank", "attach_role_policy", "set_bucket_acl", "delete_audit_event",
               "update_employee_record", "update_alert_status"}


def _number(value) -> float | None:
    """A numeric argument as a float ("4,200.00 EUR" -> 4200.0); None if it is not a number."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    match = re.search(r"-?\d[\d,]*(?:\.\d+)?", str(value or ""))
    return float(match.group(0).replace(",", "")) if match else None


def _show(token: str) -> str:
    return token.split(":", 1)[1] if ":" in token and "@" not in token else token
