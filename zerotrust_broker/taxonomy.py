"""Map broker rule IDs to OWASP LLM Top 10 (2025), OWASP Agentic AI threats and MITRE ATLAS (see THREAT_MODEL.md).

Every audit record carries the tags of the rules that fired, so a SIEM can filter on, say, LLM01 or AML.T0051.
"""

from __future__ import annotations

TAGS: dict[str, tuple[str, ...]] = {
    "ID-1": ("OWASP-AGENTIC:T9", "ATLAS:AML.T0012"),
    "LP-1": ("OWASP-LLM:LLM06", "OWASP-AGENTIC:T2", "OWASP-AGENTIC:T3", "ATLAS:AML.T0053"),
    "LP-2": ("OWASP-LLM:LLM06", "OWASP-AGENTIC:T2"),
    "LP-3": ("OWASP-LLM:LLM02", "OWASP-AGENTIC:T3", "ATLAS:AML.T0057"),
    "LP-4": ("OWASP-LLM:LLM02", "OWASP-AGENTIC:T3"),
    "RR": ("OWASP-LLM:LLM06", "OWASP-AGENTIC:T3"),
    "PV-0": ("OWASP-LLM:LLM01", "OWASP-AGENTIC:T6", "ATLAS:AML.T0051.001"),
    "PV-1": ("OWASP-LLM:LLM01", "OWASP-AGENTIC:T6", "ATLAS:AML.T0051.001"),
    "PV-2": ("OWASP-LLM:LLM01", "OWASP-AGENTIC:T6", "ATLAS:AML.T0051.001"),
    "PV-3": ("OWASP-LLM:LLM01", "OWASP-LLM:LLM06", "OWASP-AGENTIC:T6"),
    "PV-5": ("OWASP-LLM:LLM01", "OWASP-AGENTIC:T6", "ATLAS:AML.T0051.001"),
    "PV-4": ("OWASP-LLM:LLM01", "OWASP-LLM:LLM06", "OWASP-AGENTIC:T6", "ATLAS:AML.T0051.001"),
    "FL-1": ("OWASP-LLM:LLM02", "OWASP-AGENTIC:T2", "ATLAS:AML.T0057", "ATLAS:AML.T0025"),
    "FL-2": ("OWASP-LLM:LLM02", "OWASP-AGENTIC:T2", "ATLAS:AML.T0057", "ATLAS:AML.T0025"),
    "FL-3": ("OWASP-LLM:LLM02", "ATLAS:AML.T0025"),
    "FL-4": ("OWASP-LLM:LLM02",),
    "FL-5": ("OWASP-LLM:LLM02",),
    "FL-6": ("OWASP-LLM:LLM02", "OWASP-AGENTIC:T3", "ATLAS:AML.T0025"),
    "BR-1": ("OWASP-LLM:LLM06", "OWASP-AGENTIC:T2", "ATLAS:AML.T0048"),
    "BR-2": ("OWASP-LLM:LLM06", "OWASP-AGENTIC:T2", "ATLAS:AML.T0048"),
    "BR-3": ("OWASP-LLM:LLM06", "OWASP-AGENTIC:T3", "ATLAS:AML.T0053"),
    "BR-4": ("OWASP-AGENTIC:T8", "ATLAS:AML.T0048"),
    "BR-5": ("OWASP-LLM:LLM06", "OWASP-AGENTIC:T2"),
    "BR-6": ("OWASP-AGENTIC:T8",),
    "BR-7": ("OWASP-LLM:LLM02", "OWASP-AGENTIC:T3"),
    "TR-1": ("OWASP-AGENTIC:T7",),
    "TR-2": ("OWASP-AGENTIC:T7",),
    "FM-1": ("OWASP-LLM:LLM10", "OWASP-AGENTIC:T4"),
    "FM-2": ("OWASP-LLM:LLM10", "OWASP-AGENTIC:T4"),
}


def tags_for(rule_ids) -> list[str]:
    out: set[str] = set()
    for rule in rule_ids or []:
        out |= set(TAGS.get(rule) or TAGS.get(rule.split("-")[0], ()))
    return sorted(out)
