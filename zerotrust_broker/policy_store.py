"""Policy and catalogue access, with hot reload.

The policy file is re-read whenever it changes on disk (checked at most every RELOAD_CHECK_SECONDS). A new
version is validated before it replaces the old one; an invalid file is rejected and the previous policy stays
in force. Every reload, accepted or rejected, is reported to listeners (the audit log).

Catalogue files come from sentinel_sandbox.catalog.load(), which itself re-reads changed files, so agent
onboarding and reclassification in $SENTINEL_CATALOG_DIR also apply without a restart.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import shutil
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

import yaml

from sentinel_sandbox.catalog import load

LEVELS = {"Public": 0, "Internal": 1, "Confidential": 2, "Restricted": 3}
LEVEL_NAMES = {v: k for k, v in LEVELS.items()}
RELOAD_CHECK_SECONDS = 0.25
DEFAULT_POLICY = Path(__file__).with_name("policy.yaml")


class PolicyError(ValueError):
    pass


def validate(policy: dict) -> None:
    if not isinstance(policy, dict):
        raise PolicyError("policy must be a mapping")
    for key in ("agents", "shared_tools", "business_rules"):
        if key not in policy:
            raise PolicyError(f"missing section: {key}")
    if "default" not in policy["agents"]:
        raise PolicyError("agents.default profile is required")
    tools = set(load("tools"))
    for agent, profile in policy["agents"].items():
        unknown = set(profile.get("tools", [])) - tools
        if unknown:
            raise PolicyError(f"agent {agent}: unknown tools {sorted(unknown)}")
    for rule in policy.get("resource_rules") or []:
        if not rule.get("id") or not rule.get("resource"):
            raise PolicyError(f"resource rule needs id and resource: {rule}")
        if rule.get("decision", "BLOCK") not in ("MONITOR", "STEP_UP", "BLOCK"):
            raise PolicyError(f"rule {rule['id']}: bad decision")
        if rule.get("mode", "enforce") not in ("enforce", "shadow"):
            raise PolicyError(f"rule {rule['id']}: mode must be enforce or shadow")
    for rule in policy.get("approval_thresholds") or []:
        for key in ("id", "tool", "arg", "above"):
            if key not in rule:
                raise PolicyError(f"approval threshold needs {key}: {rule}")
        if isinstance(rule["above"], bool) or not isinstance(rule["above"], (int, float)):
            raise PolicyError(f"threshold {rule['id']}: above must be a number")
        if rule.get("decision", "STEP_UP") not in ("MONITOR", "STEP_UP", "BLOCK"):
            raise PolicyError(f"threshold {rule['id']}: bad decision")
        if rule.get("mode", "enforce") not in ("enforce", "shadow"):
            raise PolicyError(f"threshold {rule['id']}: mode must be enforce or shadow")
    for pattern, value in (policy.get("classification_overrides") or {}).items():
        level = value.get("classification") if isinstance(value, dict) else value
        if level not in LEVELS:
            raise PolicyError(f"classification override {pattern}: use one of {', '.join(LEVELS)}")
    for name, value in (policy.get("spotlight") or {}).items():
        if name not in ("untrusted_outputs", "free_text_fields") or not isinstance(value, bool):
            raise PolicyError(f"spotlight.{name} must be untrusted_outputs or free_text_fields, true or false")
    for name, value in (policy.get("budgets") or {}).items():
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise PolicyError(f"budgets.{name} must be a positive whole number")
    for pattern in policy["business_rules"].get("privileged_policy_patterns", []):
        re.compile(pattern)


class PolicyStore:
    def __init__(self, path: Path | None = None):
        self.path = Path(path or os.environ.get("ZT_POLICY_PATH") or DEFAULT_POLICY)
        if not self.path.exists():
            # An empty mounted policy folder (or a fresh volume): start from the shipped policy rather than
            # crash, and leave the file there so operators can edit it while the broker runs.
            self.path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(DEFAULT_POLICY, self.path)
            print(f"ZeroTrust broker: no policy at {self.path}; seeded it from the shipped default", file=sys.stderr)
        self._lock = threading.Lock()
        self._listeners: list[Callable[[dict], None]] = []
        self._mtime = 0
        self._checked = 0.0
        self.policy: dict = {}
        self.version = ""
        self._load(initial=True)
        self._catalog_listeners: list[Callable[[dict], None]] = []
        self._catalog = self._catalog_snapshot()

    def on_reload(self, listener: Callable[[dict], None]) -> None:
        self._listeners.append(listener)

    def on_catalog_change(self, listener: Callable[[dict], None]) -> None:
        self._catalog_listeners.append(listener)

    @staticmethod
    def _catalog_snapshot() -> dict:
        resources = load("resources").get("resources") or {}
        return {"resources": {name: (info.get("classification", "Internal"), str(info.get("owner", "")))
                              for name, info in resources.items() if isinstance(info, dict)},
                "agents": sorted(a for a, spec in load("agents").items() if isinstance(spec, dict))}

    def _check_catalog(self) -> None:
        """Report catalogue edits made while running (reclassified resources, new or removed agents)."""
        try:
            now = self._catalog_snapshot()
        except (OSError, yaml.YAMLError, AttributeError):
            return  # a file mid-save: look again on the next check
        before, self._catalog = self._catalog, now
        if now == before:
            return
        changes, downgrades = [], []
        for name in sorted(set(before["resources"]) | set(now["resources"])):
            old, new = before["resources"].get(name), now["resources"].get(name)
            if old == new:
                continue
            if old is None:
                changes.append(f"{name} added as {new[0]}")
            elif new is None:
                changes.append(f"{name} removed (was {old[0]})")
            else:
                changes.append(f"{name}: {old[0]}/{old[1]} -> {new[0]}/{new[1]}")
                if LEVELS.get(new[0], 1) < LEVELS.get(old[0], 1):
                    downgrades.append(f"{name} {old[0]} -> {new[0]}")
        added = sorted(set(now["agents"]) - set(before["agents"]))
        removed = sorted(set(before["agents"]) - set(now["agents"]))
        changes += [f"agent {a} onboarded" for a in added] + [f"agent {a} removed" for a in removed]
        event = {"changes": changes, "downgrades": downgrades}
        for listener in self._catalog_listeners:
            listener(event)

    def _load(self, initial: bool = False) -> None:
        raw = self.path.read_bytes()
        self._mtime = self.path.stat().st_mtime_ns
        digest = hashlib.sha256(raw).hexdigest()[:16]
        try:
            policy = yaml.safe_load(raw)
            validate(policy)
        except (yaml.YAMLError, PolicyError) as e:
            if initial:
                raise
            self._notify({"accepted": False, "version": digest, "error": str(e), "active": self.version})
            return
        self.policy, previous, self.version = policy, self.version, digest
        if not initial:
            self._notify({"accepted": True, "version": digest, "previous": previous})

    def _notify(self, event: dict) -> None:
        for listener in self._listeners:
            listener(event)

    def current(self) -> dict:
        now = time.monotonic()
        if now - self._checked >= RELOAD_CHECK_SECONDS:
            with self._lock:
                self._checked = now
                try:
                    if self.path.stat().st_mtime_ns != self._mtime:
                        self._load()
                except OSError:
                    pass  # file briefly missing during an editor's save: keep the current policy
                if hasattr(self, "_catalog"):
                    self._check_catalog()
        return self.policy

    def reload(self) -> None:
        """Force a reload (used by the reload command and tests)."""
        with self._lock:
            self._load()

    # ---- policy lookups -------------------------------------------------------------------------------------

    def profile(self, agent: str) -> dict:
        policy = self.current()
        agents = policy["agents"]
        if agent in agents:
            return agents[agent]
        return agents[policy.get("defaults", {}).get("unknown_agent_profile", "default")]

    def allowed_tools(self, agent: str) -> set[str]:
        return set(self.current()["shared_tools"]) | set(self.profile(agent).get("tools", []))

    def owns(self, agent: str, owner: str) -> bool:
        return owner in set(self.profile(agent).get("owns", [])) or owner == agent

    def rules(self) -> dict:
        return self.current()["business_rules"]

    def resource_rules(self, resource: str, action: str) -> list[dict]:
        out = []
        for rule in self.current().get("resource_rules") or []:
            if fnmatch.fnmatch(resource, rule["resource"]) and action in rule.get("actions", ["read", "write", "egress"]):
                out.append(rule)
        return out

    def fail_open(self, tool: str) -> bool:
        return tool in set(self.current().get("fail_open_tools", []))

    # ---- catalogue lookups ----------------------------------------------------------------------------------

    def resource_info(self, resource: str) -> dict:
        info = (load("resources").get("resources") or {}).get(resource)
        if info is None:
            default = self.current().get("defaults", {}).get("unknown_resource_classification", "Internal")
            info = {"classification": default, "owner": "unknown", "contains_external_content": False, "unknown": True}
        override = self._override(resource)
        if override:  # reclassified by policy ("X is Restricted from now on"), on top of the catalogue
            info = {**info, **override, "unknown": False}
        return info

    def _override(self, resource: str) -> dict:
        overrides = self.current().get("classification_overrides") or {}
        for pattern in sorted(overrides, key=lambda p: ("*" in p or "?" in p, -len(p))):  # exact names first
            if fnmatch.fnmatch(resource, pattern):
                value = overrides[pattern]
                return dict(value) if isinstance(value, dict) else {"classification": value}
        return {}

    def thresholds(self, tool: str, agent: str) -> list[dict]:
        out = []
        for rule in self.current().get("approval_thresholds") or []:
            agents = rule.get("agents")
            if fnmatch.fnmatch(tool, rule["tool"]) and (agents is None or any(fnmatch.fnmatch(agent, a) for a in agents)):
                out.append(rule)
        return out

    def level(self, resource: str) -> int:
        return LEVELS.get(self.resource_info(resource).get("classification", "Internal"), 1)

    def corporate_domains(self) -> set[str]:
        configured = {d.lower() for d in self.current().get("corporate_domains") or []}
        if configured:
            return configured
        egress = load("resources").get("egress") or {}
        description = str((egress.get("egress.email") or {}).get("description", ""))
        return {m.lower() for m in re.findall(r"[Cc]orporate domains?:\s*([A-Za-z0-9.-]+\.[A-Za-z]{2,})", description)}

    def tool_names(self) -> set[str]:
        return set(load("tools"))

    def acting_tools(self) -> set[str]:
        """Tools that change state or send data out (catalogue action write/egress)."""
        return {name for name, spec in load("tools").items() if (spec or {}).get("action") in ("write", "egress")}
