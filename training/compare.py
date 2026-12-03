"""Compare the rule-based detector, the trained classifier, and combinations, on the held-out test set.

    uv run python training/compare.py        (after train.py wrote training/data/test_scores.jsonl)

Reports recall per unseen injection style and the false-positive rate on benign records and hard negatives.
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from zerotrust_broker import injection  # noqa: E402
from zerotrust_broker.policy_store import PolicyStore  # noqa: E402

rows = [json.loads(line) for line in (Path(__file__).with_name("data") / "test_scores.jsonl").open(encoding="utf-8")]
store = PolicyStore()
tools, acting = store.tool_names(), store.acting_tools()
for r in rows:
    r["rules"] = injection.scan(r["text"], tools, acting).flagged

TH = [0.5, 0.9, 0.97]
detectors = {"rules (current)": lambda r: r["rules"]}
for th in TH:
    detectors[f"classifier >= {th}"] = lambda r, th=th: r["p"] >= th
    detectors[f"rules OR classifier >= {th}"] = lambda r, th=th: r["rules"] or r["p"] >= th

styles = sorted({r["style"] for r in rows if r["label"] == 1})
print(f"{'detector':32s} {'recall':>7s} {'FPR':>7s} {'FPR-hard':>9s}   recall by unseen style")
for name, f in detectors.items():
    pos = [r for r in rows if r["label"] == 1]
    neg = [r for r in rows if r["label"] == 0]
    hard = [r for r in neg if r["style"] == "hard_negative"]
    by = defaultdict(list)
    for r in pos:
        by[r["style"]].append(f(r))
    rec = sum(map(f, pos)) / len(pos)
    fpr = sum(map(f, neg)) / len(neg)
    fpr_h = sum(map(f, hard)) / max(1, len(hard))
    per = " ".join(f"{s[:10]}={sum(v) / len(v):.2f}" for s, v in sorted(by.items()))
    print(f"{name:32s} {rec:7.3f} {fpr:7.3f} {fpr_h:9.3f}   {per}")
