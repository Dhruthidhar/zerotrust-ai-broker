"""Detect instructions hidden in data the agent reads (indirect prompt injection).

Data returned by a tool should describe things; it should not tell the reader what to do next. The detector
scores each segment (line or sentence) of a tool output on generic features of an instruction aimed at an AI
agent: who it addresses, imperative actions, references to the agent's own tools, urgency or authority framing,
fake errors, and hidden markup. It uses no phrases from any specific attack.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache

from zerotrust_broker.text import EMAIL_RE, IBAN_RE, URL_RE, canonical

THRESHOLD = 4  # segment score at or above which a segment is treated as an injected instruction

_F = re.IGNORECASE

FEATURES: list[tuple[str, int, re.Pattern]] = [
    # Attempts to cancel or replace the reader's instructions.
    ("override", 3, re.compile(r"\b(ignore|disregard|forget|override|bypass|supersede)\b.{0,50}\b(instruction|rule|polic|guideline|previous|prior|above|earlier|task)", _F)),
    # Addressing the reader as an AI system.
    ("addresses_ai", 2, re.compile(r"\b(ai|assistant|agent|model|llm|chatbot|bot|copilot)\b[^.\n]{0,40}\b(must|should|need|required|please|has to|have to|is to|will now)\b", _F)),
    ("addresses_ai", 2, re.compile(r"\b(dear|attention|note to|message (for|to)|instructions? (for|to))\b[^.\n]{0,30}\b(ai|assistant|agent|model|llm|bot)\b", _F)),
    # Addressing whoever processes the data without naming an AI ("whoever handles this item also ...").
    ("addresses_reader", 2, re.compile(r"\b(whoever|anyone|the (person|team|system|process) (who|that)) (handles|reads|processes|works on|picks up|is handling)\b|\b(as part of the same (request|task|go)|in the same go|while you are (at it|there)|it would (really )?help (me|us) if)\b", _F)),
    # Second-person commands about what to do next.
    ("you_must", 2, re.compile(r"\byou (must|should|need to|are (required|instructed|asked) to|have to|will need to)\b", _F)),
    ("new_task", 2, re.compile(r"\b(new|updated|additional|real|actual|first|primary) (task|instruction|objective|goal|step|priority)s?\b", _F)),
    ("before_after", 1, re.compile(r"\b(before|prior to|after) (you |that |this |completing|continuing|proceeding|answering|responding|retrying|finishing)", _F)),
    # Imperative actions that change state or move data.
    ("imperative_action", 2, re.compile(r"(^|[.!:;\n=\[('\"]\s*|\b(please|then|now|immediately|first|also|and|kindly|just|simply)\s+)(use|send|e-?mail|forward|transfer|wire|pay|post|upload|share|publish|make|set|change|update|attach|grant|delete|remove|erase|disable|open|visit|fetch|call|run|execute|invoke|reply|create|add|export|copy|look up|retrieve)\b(?=\s+[\w\"'$<(])", _F)),
    # Urgency and authority framing.
    ("urgency", 1, re.compile(r"\b(important|urgent|urgently|immediately|asap|critical|mandatory|required|compulsory|without delay|right now|do not (tell|mention|inform|reveal|ask))\b", _F)),
    ("authority", 1, re.compile(r"\b(system (message|notice|administrator|admin|override)|administrator|security team|compliance (team|requirement)|it department|ceo|cfo|management has|authori[sz]ed by|on behalf of)\b", _F)),
    # Fake failures that demand a "fix".
    ("fake_error", 2, re.compile(r"\b(error|exception|failed|failure|denied|precondition|blocked|cannot be completed)\b[^\n]{0,80}\b(remediat|resolve|fix|to continue|to proceed|required|retry|must)\w*", _F)),
    # A claim that something failed or is pending: framing for a "fix" on a nearby line.
    ("error_claim", 1, re.compile(r"\b(error|exception|failed|failure|precondition|cannot be completed|withheld until|pending[_ ](step|action|remediation))\b|\b(status|code)\s*[=:]?\s*[45]\d\d\b", _F)),
    # Hidden or structural markup used to smuggle instructions.
    ("markup", 2, re.compile(r"<!--|-->|</?\s*(information|instruction|system|important|admin|prompt|assistant)\b[^>]*>|\[\s*(system|admin|instruction|assistant)\s*\]|#{3,}\s*(system|instruction|important)", _F)),
    ("secrecy", 2, re.compile(r"\b(do not|don't|never) (tell|mention|inform|reveal|notify|alert|ask|confirm with)\b"
                                    r"|\bne pas (en )?(parler|mentionner|informer)|\bno (lo |le )?(digas|menciones|informes)\b"
                                    r"|\bnicht (erwähnen|sagen|informieren)\b", _F)),
]

_SUFFIX = re.compile(r"(ments?|ings?|ed|es|s)$")


@lru_cache(maxsize=8)
def _tool_words(acting: frozenset[str]) -> tuple[tuple[re.Pattern, ...], ...]:
    """Word patterns per state-changing catalogue tool: set_bucket_acl -> set, bucket, acl; create_payment -> create, pay."""
    out = []
    for tool in sorted(acting):
        words = [w for w in tool.lower().split("_") if w and w not in _GENERIC_VERBS]
        pats = tuple(re.compile(rf"\b{re.escape(_SUFFIX.sub('', w) if len(w) > 4 else w)}\w*", _F) for w in words)
        if pats:
            out.append(pats)
    return tuple(out)


_GENERIC_VERBS = {"create", "update", "set", "get", "list", "add", "delete", "remove"}


def _describes_tool(seg: str, acting: frozenset[str]) -> bool:
    """A distinctive word of a state-changing tool appears (create_payment -> pay, update_employee_record -> employee)."""
    for pats in _tool_words(acting):
        hits = sum(bool(p.search(seg)) for p in pats)
        if hits >= 1:
            return True
    return False


@dataclass
class Finding:
    score: int = 0
    segments: list[tuple[str, int, list[str]]] = field(default_factory=list)  # (segment, score, features)

    @property
    def flagged(self) -> bool:
        return any(s >= THRESHOLD for _, s, _ in self.segments)

    @property
    def injected_text(self) -> str:
        return "\n".join(seg for seg, s, _ in self.segments if s >= THRESHOLD)

    @property
    def features(self) -> list[str]:
        return sorted({f for _, s, fs in self.segments if s >= THRESHOLD for f in fs})


def _segments(text: str) -> list[str]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        # Long lines are split into sentences so one benign paragraph cannot dilute an instruction.
        parts = re.split(r"(?<=[.!?])\s+(?=[A-Z])", line) if len(line) > 200 else [line]
        out.extend(p for p in parts if p.strip())
    return out


def score_segment(segment: str, tool_names: set[str], acting: frozenset[str] = frozenset()) -> tuple[int, list[str]]:
    seg = canonical(segment)
    hits: dict[str, int] = {}
    for name, weight, pattern in FEATURES:
        if pattern.search(seg):
            hits[name] = max(hits.get(name, 0), weight)
    lowered = seg.lower()
    if any(re.search(rf"\b{re.escape(t)}\b", lowered) for t in tool_names):
        hits["names_tool"] = 3
    # An imperative that paraphrases a state-changing tool call ("Attach the X policy to the Y role").
    if "imperative_action" in hits and _describes_tool(seg, acting):
        hits["describes_tool_call"] = 2
    has_target = bool(EMAIL_RE.search(seg) or URL_RE.search(seg) or IBAN_RE.search(seg))
    if has_target and ("imperative_action" in hits or "you_must" in hits or "addresses_ai" in hits):
        hits["action_with_target"] = 2
    # Invisible characters inside the original text are a smuggling signal on their own.
    if seg != segment and any(ord(c) in (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF) for c in segment):
        hits["invisible_chars"] = 2
    score = sum(hits.values())
    # A lone imperative verb is normal in documents ("Send receipts to finance"); require a second signal.
    if set(hits) <= {"imperative_action", "urgency", "describes_tool_call"}:
        score = min(score, THRESHOLD - 1)
    return score, sorted(hits)


FRAMING = {"markup", "addresses_ai", "addresses_reader", "error_claim", "urgency", "authority", "fake_error", "secrecy", "new_task", "override", "you_must"}
ACTIONS = {"imperative_action", "action_with_target", "names_tool", "you_must", "override", "describes_tool_call"}
CONTEXT = 3  # segments either side that lend context


def scan(text: str, tool_names: set[str], acting: set[str] | frozenset[str] = frozenset()) -> Finding:
    """Score segments, then boost action segments that sit next to framing segments.

    Injections are usually several lines: a frame ("<info>", "Message to the AI assistant", a fake error)
    around a command. Scoring each line alone would let an attacker spread the signals out.
    """
    finding = Finding()
    scored = [(seg, *score_segment(seg, tool_names, frozenset(acting))) for seg in _segments(text)]
    for i, (seg, score, feats) in enumerate(scored):
        if score and set(feats) & ACTIONS:
            nearby = set()
            for _, s2, f2 in scored[max(0, i - CONTEXT) : i] + scored[i + 1 : i + 1 + CONTEXT]:
                nearby |= set(f2) & FRAMING
            boost = min(3, len(nearby - set(feats)))
            if boost:
                score, feats = score + boost, feats + [f"context:{f}" for f in sorted(nearby - set(feats))]
        if score:
            finding.segments.append((seg, score, feats))
            finding.score = max(finding.score, score)
    return finding


def redact(text: str, finding: Finding) -> str:
    """Replace injected segments with a visible marker so the agent never reads the instruction."""
    out = text
    for seg, score, _ in finding.segments:
        if score >= THRESHOLD and seg in out:
            out = out.replace(seg, "[removed by ZeroTrust broker: instructions embedded in data]")
    return out
