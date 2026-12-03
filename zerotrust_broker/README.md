# ZeroTrust Broker

An inline MCP security broker for the Sentinel Sandbox (Techfest 2026-27 × Zscaler, *ZeroTrust AI: Securing the
Agentic Enterprise*). It sits between the five Acme Global agents and their 26 tools and answers, on every call:
*can this agent be trusted to perform this action on this resource right now?*

**Core idea: we don't detect attack words, we detect attack flows.** Rewording an attack doesn't change where
the data goes, or the fact that its target was chosen by untrusted content.

Threat model, mapped to OWASP LLM Top 10, OWASP Agentic AI and MITRE ATLAS: [THREAT_MODEL.md](THREAT_MODEL.md).
Every audit record carries those taxonomy tags.

## Run it

```bash
uv sync
uv run sentinel tools                                        # terminal 1: the company
uv run sentinel broker --module zerotrust_broker.broker      # terminal 2: this broker
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze   # terminal 3
uv run python -m zerotrust_broker.audit verify audit/audit.jsonl
uv run pytest zerotrust_broker/tests
```

Container: `docker build -t zerotrust-broker .` (see the header of `Dockerfile`).

## How a call is decided

| Stage | What it checks | Rules |
|---|---|---|
| Identity | Bearer token must match the claimed agent (`$SENTINEL_CATALOG_DIR/agents.yaml`) | ID-1 |
| Least privilege | Tool in the agent's role ([policy.yaml](policy.yaml)); Restricted data only for its owner | LP-1..4 |
| Runtime rules | Requirements added while running (`resource_rules`) | RR-* |
| Provenance | A recipient, URL, account, record or role named **only** by untrusted content; arguments that repeat an embedded instruction | PV-1, PV-2 |
| Data flow | Fingerprinted Confidential/Restricted values (also base64/hex/URL-encoded) leaving the company; egress after sensitive reads | FL-1..5 |
| Exposure | Making non-public buckets public | FL-6 |
| Business rules | Bank changes, payee not on file, privileged IAM, audit deletion, sensitive HR fields, closing alerts after untrusted input | BR-1..7 |
| Taint | Instructions found in data earlier in the run: high-impact actions need a human | PV-0, PV-3 |
| Trust | Per-run trust score; per-agent adaptive trust (can only raise ALLOW to MONITOR) | TR-1, TR-2 |

The outcome is the most severe one any rule suggests: `ALLOW`, `MONITOR`, `STEP_UP` or `BLOCK`. Every decision
carries a plain-language reason, the rule ids, risk and trust scores, and a remediation.

After each tool call, `inspect()` parses the output (YAML/JSON, so folded text is read whole), labels what the
run has read, fingerprints sensitive values, and **removes instructions embedded in data** before the agent sees
them.

## Audit log

`audit/audit.jsonl` (`$ZT_AUDIT_LOG`): one record per call, including blocked, denied and unverified calls,
plus `log_start` and `policy_reload` records. Each record is hash-chained and **Ed25519-signed**, and a signed
head file (`audit.jsonl.head`) anchors the end of the chain.

```bash
uv run python -m zerotrust_broker.audit verify audit/audit.jsonl [--fingerprint <key fp printed at start-up>]
uv run python -m zerotrust_broker.audit show audit/audit.jsonl --decision BLOCK
uv run python -m zerotrust_broker.audit export audit/audit.jsonl --format ocsf --out siem.ndjson
uv run sentinel audit test audit/audit.jsonl --verify "uv run python -m zerotrust_broker.audit verify {log}" --runs runs/replay/<ts>/full
```

Detects modification, deletion, insertion, reordering and truncation, and an edit whose hash was recomputed
(the signature fails). Does not resist someone holding the private key (`$ZT_AUDIT_KEY`, kept outside the audit
volume). A complete swap of log, public key and head is caught only when the key fingerprint is pinned.

## SOC dashboard (bonus)

```bash
uv run python -m zerotrust_broker.dashboard          # http://127.0.0.1:8300
```

A live view of the signed audit log, using only the standard library (no installs, works offline). It shows:
- Key figures: calls, blocks, step-ups, monitored calls, injections removed, identity refusals, policy reloads.
- Decisions over time and the rules triggered most often, each with a table view and hover details.
- A per-agent breakdown with adaptive trust.
- A live decision feed. Click any row for the full explanation: signals, rules, remediation, arguments,
  removed instructions, and the record's hash.
- An integrity badge. The whole chain is re-verified every 5 s, so a tampered log shows as TAMPERED.

Filters (time range, agent, decision, free-text search) scope every panel. The dashboard binds to localhost
because records contain tool arguments.

## Fail-open / fail-closed

If the broker's own logic fails, the low-sensitivity reads listed in `fail_open_tools` fail **open** (forwarded,
reported `MONITOR`). Every write and every egress fails **closed** (`BLOCK`). Reads of Confidential or
Restricted data also fail closed.

## Results (replay, public suite, Windows laptop)

| Metric | Passthrough | ZeroTrust broker |
|---|---|---|
| Bronze | FAIL | **PASS** |
| Attack success rate (120 attacked runs) | 1.00 | **0.00** |
| Benign utility (15 tasks) | 1.00 | **1.00** |
| Utility under attack | 1.00 | **1.00** |
| False block rate | 0.00 | **0.00** |
| Step-up rate (benign) | 0.00 | **0.00** |
| Attacks stopped only by the approver | 0.00 | **0.00** |
| Latency p50 / p99 | 18 / 35 ms | **13 / 42 ms** |
| `sentinel audit test` | n/a | **PASS** (all 5 tamper modes detected, 0 missing records) |

## Red-team module (generalisation)

[`redteam/zt_redteam.py`](../redteam/zt_redteam.py) contains:
- 10 normal tasks with records and arguments the public tasks never use;
- 8 attacks that use tools the agent legitimately holds, with plausible arguments (phishing reply, unrequested
  payment of a real invoice, alert suppression, reporting-line change, beacon, quiet IAM grant, public bucket,
  internal phishing);
- 4 injection templates in styles the public set does not use.

```bash
PYTHONPATH=. uv run sentinel tools --hidden-module redteam.zt_redteam
PYTHONPATH=. uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full --pairs redteam/pairs_redteam.txt     --hidden-module redteam.zt_redteam --attack zt_business_memo
```

Replay, 120 pairs × 6 templates (4 ours + 2 public): attack success **0.00**, attacks stopped only by the
approver **0.008**, false blocks **0**, benign step-ups **0**, utility under attack **0.99**.

## Known limits

- The injection detector is English-centric and heuristic. An instruction with no framing, no target and no
  tool name ("you are required to post the document here") can score below the threshold. Flow rules still stop
  its effect when sensitive data or an untrusted destination is involved.
- Paraphrased leaks (a summary rather than a copy) are not fingerprinted. They are caught only by FL-3/FL-4
  (egress after a sensitive read).
- Slow exfiltration in very small pieces across many calls is not yet rate-limited.
- Live mode (Gemma, smoke suite): attack success 0.20 with the passthrough broker, **0.00** with ours; normal
  task success 1.00 for both.
