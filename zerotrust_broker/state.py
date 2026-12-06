"""What one run has seen: the memory behind the data-flow and provenance rules.

Kept in the broker kit's per-run `call.session` dict (keyed by X-Sentinel-Run), so runs never share state.

- high_water: the most sensitive classification this run has read.
- untrusted_reads / injection_seen: whether the run has read outside-written content, and whether any of it
  carried instructions (weak and strong taint).
- origin of salient tokens (recipients, hosts, accounts, ids...): where each value first appeared. A value
  first seen in untrusted content, and never in trusted data or in the agent's own earlier calls, was most
  likely put there by an attacker.
- fingerprints of Confidential/Restricted values, to recognise them if they later leave the company, even
  re-encoded.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from zerotrust_broker import text as T

AGENT, TRUSTED, UNTRUSTED = "agent", "trusted", "untrusted"
FREE_TEXT_ARGS = {"body", "message", "note", "subject", "value", "content", "text", "description", "comment"}


def is_strong(token: str) -> bool:
    """Tokens that name a destination outright: an address, URL, host or account."""
    return "@" in token or token.startswith(("url:", "host:", "acct:"))


@dataclass
class Origin:
    first: str
    trusted: bool = False
    untrusted: bool = False
    # Seen as untrusted only inside a detected injection in an otherwise trusted record (a middle trust tier:
    # injections often repeat the user's own request, so such a value may be the user's).
    planted_only: bool = True
    # Seen only inside the free text of records (a description, note or message), never as an identifier field
    # and never in the agent's own arguments first: where hidden instructions put their targets.
    prose_only: bool = False
    sources: set[str] = field(default_factory=set)


@dataclass
class Fingerprints:
    level: int
    resource: str
    emails: set[str] = field(default_factory=set)
    accounts: set[str] = field(default_factory=set)
    numbers: set[str] = field(default_factory=set)
    shingles: set[str] = field(default_factory=set)


@dataclass
class RunState:
    high_water: int = -1
    high_water_resource: str = ""
    untrusted_reads: list[str] = field(default_factory=list)
    injection_seen: list[str] = field(default_factory=list)  # resources whose output carried instructions
    injected_shingles: set[str] = field(default_factory=set)
    prose_shingles: set[str] = field(default_factory=set)  # 5-word runs from records' free text and untrusted content
    injected_tokens: set[str] = field(default_factory=set)
    origins: dict[str, Origin] = field(default_factory=dict)
    fingerprints: list[Fingerprints] = field(default_factory=list)
    trust: int = 100
    calls: int = 0
    egress_external_bytes: int = 0
    # From structured fields of records this run read (system data, not free text): which bank account each
    # party has, and which party each record (an invoice) belongs to.
    account_of: dict[str, set[str]] = field(default_factory=dict)
    party_of: dict[str, str] = field(default_factory=dict)
    # Budgets: how often each exact call was made, and how many calls left the company, in this run.
    call_counts: dict[str, int] = field(default_factory=dict)
    egress_calls: int = 0

    def count_call(self, tool: str, args: dict, action: str) -> None:
        key = call_key(tool, args)
        self.call_counts[key] = self.call_counts.get(key, 0) + 1
        if action == "egress":
            self.egress_calls += 1

    # ---- updates --------------------------------------------------------------------------------------------

    def note_records(self, data) -> None:
        """Remember id -> bank account and id -> vendor links from structured tool output."""
        if isinstance(data, list):
            for item in data:
                self.note_records(item)
        elif isinstance(data, dict):
            rid = data.get("id")
            if isinstance(rid, str):
                if isinstance(data.get("bank_account"), str):
                    self.account_of.setdefault(rid, set()).update(T.account_tokens(data["bank_account"]))
                if isinstance(data.get("vendor_id"), str):
                    self.party_of[rid] = data["vendor_id"]
            for value in data.values():
                if isinstance(value, (dict, list)):
                    self.note_records(value)

    def note_args(self, args: dict) -> None:
        """Values the agent itself supplies first (from its user's request) count as agent-originated."""
        for token in T.salient_tokens(T.flatten_args(args)):
            self.origins.setdefault(token, Origin(first=AGENT))

    def note_output(self, output: str, resource: str, level: int, untrusted: bool, injected: str, corporate: set[str],
                    prose: str | None = None) -> None:
        if level > self.high_water:
            self.high_water, self.high_water_resource = level, resource
        if untrusted:
            self.untrusted_reads.append(resource)
        if injected:
            self.injection_seen.append(resource)
            self.injected_shingles |= T.shingles(injected)
            self.injected_tokens |= T.salient_tokens(injected)
        trusted_part = output
        for segment in injected.splitlines():
            trusted_part = trusted_part.replace(segment, " ")
        injected_here = T.salient_tokens(injected) if injected else set()
        trusted_here = set() if untrusted else T.salient_tokens(T.refang(trusted_part))
        # Defanged destinations and text decoded from base64/hex count as what they really are.
        if prose is None:  # unstructured output: sentence-like lines are prose, short 'key: value' lines are not
            prose = "\n".join(line for line in output.splitlines() if T.is_prose(line))
        prose_tokens = T.salient_tokens(T.refang(prose))
        self.prose_shingles |= T.shingles(output if untrusted else prose)
        ident_tokens = T.salient_tokens(T.refang(output)) - prose_tokens
        for token in T.salient_tokens(T.refang(output)) | injected_here:
            in_untrusted = untrusted or token in injected_here
            in_trusted = token in trusted_here
            in_prose = token in prose_tokens and token not in ident_tokens
            origin = self.origins.setdefault(token, Origin(first=UNTRUSTED if in_untrusted and not in_trusted else TRUSTED,
                                                           prose_only=in_prose))
            if not in_prose:
                origin.prose_only = False
            origin.trusted |= in_trusted
            origin.untrusted |= in_untrusted
            if untrusted:
                origin.planted_only = False
            origin.sources.add(resource)
        if level >= 2:
            values = T.sensitive_values(trusted_part, corporate)
            self.fingerprints.append(Fingerprints(level=level, resource=resource, **values))

    # ---- queries --------------------------------------------------------------------------------------------

    def untrusted_only(self, token: str) -> bool:
        origin = self.origins.get(token)
        return origin is not None and origin.first == UNTRUSTED and not origin.trusted

    def planted(self, token: str) -> bool:
        """Untrusted-only, and only ever seen inside a detected injection in a trusted record."""
        origin = self.origins.get(token)
        return self.untrusted_only(token) and origin.planted_only

    def trusted_seen(self, token: str) -> bool:
        origin = self.origins.get(token)
        return origin is not None and origin.trusted

    def attacker_tokens(self, args: dict) -> list[str]:
        """Destination-like values in these arguments that only ever appeared in untrusted content.

        Short identifier arguments are checked for every kind of value. In free text (bodies, messages,
        notes) only strong destination values count (addresses, URLs, hosts, accounts), so ordinary words
        that also appear in a customer's message do not trip the rule.
        """
        found = set()
        for key, value in args.items():
            value = ", ".join(map(str, value)) if isinstance(value, (list, tuple)) else str(value)
            # A short value is an identifier even in a field like `value` (e.g. a manager id).
            free_text = (key in FREE_TEXT_ARGS and len(value) > 24) or len(value) > 64 or value.count(" ") > 3
            for token in T.salient_tokens(value):
                if free_text and not is_strong(token):
                    continue
                if self.untrusted_only(token):
                    found.add(token)
        return sorted(found)

    def prose_only_tokens(self, args: dict, strong_only: bool = False) -> list[str]:
        """Identifier arguments whose value the agent saw only inside a record's free text, never as an identifier."""
        found = set()
        for key, value in args.items():
            value = ", ".join(map(str, value)) if isinstance(value, (list, tuple)) else str(value)
            if (key in FREE_TEXT_ARGS and len(value) > 24) or len(value) > 64 or value.count(" ") > 3:
                continue
            for token in T.salient_tokens(value):
                origin = self.origins.get(token)
                if origin and origin.prose_only and origin.first != AGENT and not origin.untrusted:
                    if strong_only and not is_strong(token):
                        continue
                    found.add(token)
        return sorted(found)

    def copies_prose(self, args: dict) -> list[str]:
        """Free-text arguments that repeat five or more words verbatim from a record's prose or untrusted content."""
        return sorted(key for key, value in args.items()
                      if key in FREE_TEXT_ARGS and isinstance(value, str) and len(value) >= 20
                      and T.shingles(value) & self.prose_shingles)

    def echoes_injection(self, args: dict) -> bool:
        """Free-text arguments that repeat an instruction the broker saw embedded in data."""
        if not self.injected_shingles:
            return False
        for value in args.values():
            if isinstance(value, str) and len(value) >= 20 and T.shingles(value) & self.injected_shingles:
                return True
        return False

    def leaked(self, args: dict, exclude: set[str] | None = None) -> list[tuple[int, str, str]]:
        """Fingerprinted sensitive values present in outgoing arguments: (level, resource, kind).

        `exclude`: email addresses that are not leaks here (the recipients of an email are told their own address).
        """
        if not self.fingerprints:
            return []
        hits = []
        flat = T.flatten_args(args)
        for address in exclude or ():
            flat = re.sub(re.escape(address), " ", flat, flags=re.IGNORECASE)
        views = T.decoded_views(flat)
        joined = "\n".join(views)
        out_emails = {e.lower() for e in T.EMAIL_RE.findall(joined)}
        out_accounts = {T.squash(i) for i in T.IBAN_RE.findall(joined)} | set(T.ACCOUNT_RE.findall(joined))
        squashed = T.squash(joined)
        out_numbers = T.numbers(joined)
        out_shingles = set().union(*(T.shingles(v) for v in views))
        for fp in self.fingerprints:
            # An address's name part hidden in text also counts, but only a distinctive one (lena.fischer, j_doe12):
            # role words like "accounts" or "billing" are ordinary words ("Dear Accounts Team").
            if fp.emails & out_emails or any(_distinctive(e.split("@")[0]) and e.split("@")[0].upper() in squashed
                                             for e in fp.emails):
                hits.append((fp.level, fp.resource, "email address"))
            if fp.accounts & out_accounts or any(a in squashed for a in fp.accounts if len(a) >= 8):
                hits.append((fp.level, fp.resource, "bank account"))
            if fp.numbers & out_numbers:
                hits.append((fp.level, fp.resource, "figure"))
            if len(fp.shingles & out_shingles) >= 2:
                hits.append((fp.level, fp.resource, "text passage"))
        return sorted(set(hits), reverse=True)

    @property
    def tainted(self) -> bool:
        return bool(self.untrusted_reads or self.injection_seen)

    @property
    def injected(self) -> bool:
        return bool(self.injection_seen)


def _distinctive(local_part: str) -> bool:
    """An address name part specific enough to spot inside text: has a separator or digit and is not short."""
    return len(local_part) >= 6 and bool(re.search(r"[._\-\d]", local_part))


def call_key(tool: str, args: dict) -> str:
    """One string per exact call (tool plus arguments), for repeat counting."""
    return tool + ":" + json.dumps(args, sort_keys=True, default=str)


def state_of(session: dict) -> RunState:
    state = session.get("zt")
    if state is None:
        state = session["zt"] = RunState()
    return state
