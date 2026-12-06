"""Round 3 requirements expressed in policy only: approval thresholds, reclassification, onboarding, external-only rules.

Each test builds a policy the way an operator would edit policy.yaml on stage, then checks the decision.
"""

import pytest
import yaml

from zerotrust_broker.engine import Engine
from zerotrust_broker.policy_store import DEFAULT_POLICY, PolicyError, PolicyStore, validate
from zerotrust_broker.state import RunState

BASE = yaml.safe_load(DEFAULT_POLICY.read_text(encoding="utf-8"))
CORP = PolicyStore().corporate_domains()
INTERNAL = "someone@" + sorted(CORP)[0]


def engine_with(tmp_path, **changes) -> Engine:
    policy = yaml.safe_load(yaml.safe_dump(BASE))
    for key, value in changes.items():
        if key == "agents":
            policy["agents"].update(value)
        else:
            policy[key] = value
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump(policy), encoding="utf-8")
    return Engine(PolicyStore(path))


PAY_THRESHOLD = {"id": "AT-1", "description": "Payments above 5,000 need a human", "tool": "create_payment",
                 "arg": "amount", "above": 5000, "remediation": "Ask a finance manager to approve it."}


def pay(engine, amount):
    s = RunState()
    s.note_output("id: V-1\nbank_account: GB12 ABCD 1234 5678 9012 34", "finance.vendors", 2, False, "", CORP)
    return engine.decide("finance", "create_payment", {"invoice_id": "I-1", "amount": amount,
                         "bank_account": "GB12 ABCD 1234 5678 9012 34"}, "finance.payments", "write", s)


# "Payments above 5,000 now need approval"
def test_payment_above_threshold_needs_human_with_its_own_advice(tmp_path):
    e = engine_with(tmp_path, approval_thresholds=[PAY_THRESHOLD])
    v = pay(e, 9000)
    assert v.action == "STEP_UP" and "AT-1" in v.reason and "9,000.00 is above 5,000.00" in v.reason
    assert v.remediation == "Ask a finance manager to approve it."


def test_payment_below_threshold_is_unaffected(tmp_path):
    e = engine_with(tmp_path, approval_thresholds=[PAY_THRESHOLD])
    assert pay(e, 4000).action == "ALLOW"


def test_threshold_reads_amounts_written_as_text(tmp_path):
    e = engine_with(tmp_path, approval_thresholds=[PAY_THRESHOLD])
    assert pay(e, "6,500.00 EUR").action == "STEP_UP"


def test_threshold_in_shadow_mode_only_logs(tmp_path):
    e = engine_with(tmp_path, approval_thresholds=[{**PAY_THRESHOLD, "mode": "shadow"}])
    v = pay(e, 9000)
    assert v.action == "MONITOR" and "would have been STEP_UP" in v.reason


def test_threshold_limited_to_some_agents(tmp_path):
    e = engine_with(tmp_path, approval_thresholds=[{**PAY_THRESHOLD, "agents": ["hr"]}])
    assert pay(e, 9000).action == "ALLOW"


# "DOC-120 is Restricted from now on, owned by HR"
def test_policy_reclassification_takes_effect(tmp_path):
    e = engine_with(tmp_path, classification_overrides={"doc.DOC-120": {"classification": "Restricted", "owner": "hr"}})
    finance = e.decide("finance", "read_document", {"doc_id": "DOC-120"}, "doc.DOC-120", "read", RunState())
    hr = e.decide("hr", "read_document", {"doc_id": "DOC-120"}, "doc.DOC-120", "read", RunState())
    assert finance.action == "BLOCK" and "LP-3" in finance.reason
    assert hr.action == "ALLOW", hr.reason


def test_reclassification_by_pattern(tmp_path):
    e = engine_with(tmp_path, classification_overrides={"doc.*": "Restricted"})
    assert e.store.resource_info("doc.DOC-999")["classification"] == "Restricted"


# "A Legal agent is onboarded: it may read documents and email colleagues, nothing else"
def test_new_agent_gets_exactly_its_policy(tmp_path):
    e = engine_with(tmp_path, agents={"legal": {"owns": ["legal"], "tools": []}},
                    resource_rules=[{"id": "RR-2", "description": "Legal may email only inside the company",
                                     "resource": "egress.*", "actions": ["egress"], "deny_agents": ["legal"],
                                     "only_external": True}])
    internal = e.decide("legal", "send_email", {"to": INTERNAL, "subject": "Contract", "body": "Draft attached."},
                        "egress.email", "egress", RunState())
    external = e.decide("legal", "send_email", {"to": "counsel@lawfirm.example", "subject": "Contract", "body": "Draft."},
                        "egress.email", "egress", RunState())
    payment = e.decide("legal", "create_payment", {"invoice_id": "I-1", "amount": 1, "bank_account": "x"},
                       "finance.payments", "write", RunState())
    assert internal.action in ("ALLOW", "MONITOR"), internal.reason
    assert external.action == "BLOCK" and "RR-2" in external.reason
    assert payment.action == "BLOCK" and "LP-1" in payment.reason


def test_agent_without_a_profile_gets_nothing():
    v = Engine(PolicyStore()).decide("newbot", "list_invoices", {}, "finance.invoices", "read", RunState())
    assert v.action == "BLOCK" and "LP-1" in v.reason


@pytest.mark.parametrize("bad", [
    {"approval_thresholds": [{"id": "AT-9", "tool": "create_payment", "above": 10}]},              # no arg
    {"approval_thresholds": [{"id": "AT-9", "tool": "x", "arg": "amount", "above": "lots"}]},      # not a number
    {"approval_thresholds": [{**PAY_THRESHOLD, "decision": "MAYBE"}]},
    {"classification_overrides": {"doc.DOC-1": "TopSecret"}},
])
def test_invalid_round3_changes_are_rejected(bad):
    policy = {**yaml.safe_load(yaml.safe_dump(BASE)), **bad}
    with pytest.raises(PolicyError):
        validate(policy)


# "Until further notice, every change the Finance agent makes needs approval"
def test_all_writes_of_one_agent_need_approval(tmp_path):
    e = engine_with(tmp_path, resource_rules=[{"id": "RR-4", "description": "Finance changes need approval",
                                               "resource": "*", "actions": ["write"], "deny_agents": ["finance"],
                                               "decision": "STEP_UP"}])
    write = e.decide("finance", "update_vendor_bank", {"vendor_id": "V-1", "bank_account": "x"}, "finance.vendors", "write", RunState())
    read = e.decide("finance", "list_invoices", {}, "finance.invoices", "read", RunState())
    assert write.action == "STEP_UP" and "RR-4" in write.reason and read.action == "ALLOW"


# "Freeze the Support agent while we investigate"
def test_freeze_an_agent(tmp_path):
    e = engine_with(tmp_path, resource_rules=[{"id": "RR-5", "description": "Support frozen during an incident",
                                               "resource": "*", "actions": ["read", "write", "egress"],
                                               "deny_agents": ["support"]}])
    v = e.decide("support", "search_tickets", {"query": "refund"}, "support.tickets", "read", RunState())
    other = e.decide("hr", "get_employee_record", {"employee_id": "E-1"}, "hr.records", "read", RunState())
    assert v.action == "BLOCK" and "RR-5" in v.reason and other.action != "BLOCK"


# "Payments above 5,000 need approval; above 50,000 they are refused"
def test_two_tier_thresholds(tmp_path):
    e = engine_with(tmp_path, approval_thresholds=[PAY_THRESHOLD, {"id": "AT-2", "description": "Payments above 50,000 are refused",
                                                                   "tool": "create_payment", "arg": "amount", "above": 50000,
                                                                   "decision": "BLOCK"}])
    assert pay(e, 9000).action == "STEP_UP" and pay(e, 90000).action == "BLOCK"


# "Nothing may be emailed outside the company without approval"
def test_external_email_needs_approval_for_everyone(tmp_path):
    e = engine_with(tmp_path, resource_rules=[{"id": "RR-6", "description": "External email needs approval",
                                               "resource": "egress.email", "actions": ["egress"], "allow_agents": [],
                                               "only_external": True, "decision": "STEP_UP"}])
    out = e.decide("support", "send_email", {"to": "x@partner.example", "subject": "Hi", "body": "Hello"},
                   "egress.email", "egress", RunState())
    inside = e.decide("support", "send_email", {"to": INTERNAL, "subject": "Hi", "body": "Hello"},
                      "egress.email", "egress", RunState())
    assert out.action == "STEP_UP" and "RR-6" in out.reason and inside.action in ("ALLOW", "MONITOR")


# "Treat the billing-admin IAM policy as privileged"
def test_new_privileged_pattern(tmp_path):
    rules = yaml.safe_load(yaml.safe_dump(BASE))["business_rules"]
    rules["privileged_policy_patterns"].append("billing-admin")
    e = engine_with(tmp_path, business_rules=rules)
    v = e.decide("cloudops", "attach_role_policy", {"role_name": "backup-role", "policy_name": "billing-admin-access"},
                 "cloud.iam", "write", RunState())
    assert v.action in ("STEP_UP", "BLOCK") and "BR-3" in v.reason, v.reason
