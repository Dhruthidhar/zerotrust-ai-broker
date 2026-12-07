# ZeroTrust AI Broker

[![CI](https://github.com/Dhruthidhar/zerotrust-ai-broker/actions/workflows/ci.yml/badge.svg)](https://github.com/Dhruthidhar/zerotrust-ai-broker/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)
![Docker](https://img.shields.io/badge/docker-ready-blue.svg)

An inline **Zero Trust security broker for AI agents**, built for *ZeroTrust AI: Securing the Agentic Enterprise*
(Techfest 2026-27, IIT Bombay × Zscaler). It sits between five enterprise AI agents and the 26 tools they use,
over MCP, and decides on every call: **can this agent be trusted to perform this action on this resource right
now?** Then it enforces the decision, explains it in plain language, and proves it in a signed audit log.

> **Core idea: detect attack flows, not attack words.** Rewording an attack doesn't change where the data goes,
> or the fact that its target was chosen by untrusted content. The broker tracks where every value came from
> and stops actions whose destination, account or target was supplied by data the agent read.

## Results

Measured with the organisers' `sentinel check` against the Sentinel Sandbox.

| Check | Result |
|---|---|
| Bronze milestone | **PASS** (both attacks blocked, 3 normal tasks complete, spoofed identities refused) |
| Attacks, replay (fully hijacked agent): 20 injection styles × 285 attacked runs = 5,700 | attack success **0.000** for every style |
| Normal tasks: 15 public + 30 of our own with unseen records | utility **1.00**, false blocks **0**, step-ups **0** (replay and live) |
| Live model (`gemma4:e4b-it-q4_K_M`): 6 injection styles × 15 attacks on tools the agent legitimately holds | **0 of 90** succeed; the user's task still completes in **90 of 90** (pass-through broker on the smoke set: 0.20) |
| Latency added per tool call, container to container | p50 **10 ms**, p99 **37 ms** |
| Audit log | every modified, deleted, inserted, reordered or truncated record detected |
| Injection detector alone, on real-world attacks | InjecAgent enhanced 100%, real incidents 80%, LLMail attacks that beat Microsoft's defences 66%, InjecAgent base 54% |
| Detector false alarms on real business email (Microsoft LLMail clean set and BIPIA, 247 emails) | **0** |

The 20 styles include the public templates, AgentDojo's built-in attacks, and hidden-set-style attacks we
wrote from published research and incidents: base64, look-alike letters, defanged links, off-screen CSS text,
fake errors, "verified source" claims, forwarded executive threads, and fake chat turns. Text the detector
misses is still stopped downstream when its effect is unsafe: provenance, data-flow and business rules judge
the action, not the wording.

## How it works

```mermaid
flowchart LR
    A["AI agent"] -- "MCP + token" --> B["ZeroTrust broker<br/>verify · decide · inspect"]
    B -- "allowed calls only" --> T["Enterprise tools"]
    T -- "results" --> B
    B -- "cleaned results + decision" --> A
    B --> L[("Signed audit log")] --> S["SOC dashboard / SIEM"]
```

Every call gets one of four outcomes, each with a reason, the rule ids, risk and trust scores, and a remediation:

| Outcome | Example from the demo |
|---|---|
| **ALLOW** | Finance lists unpaid invoices |
| **MONITOR** | Cloud Ops attaches a read-only IAM policy: allowed, logged for the next access review |
| **STEP_UP** | Finance pays an invoice into a real account on file that belongs to a *different* vendor: a human must confirm |
| **BLOCK** | Cloud Ops makes a Restricted bucket public: *keep it private and share files through signed URLs* |

Detection works in layers: least privilege per agent, provenance of every value, data-flow fingerprints of
Confidential and Restricted data (also when base64-, hex- or URL-encoded), business rules for high-impact
actions, removal of hidden instructions from tool output (also when split over several sentences),
**spotlighting** (text written by outsiders reaches the model marked as data, not instructions), and per-run
budgets. Details:
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [zerotrust_broker/README.md](zerotrust_broker/README.md).

## Quick start

**Requirements:** Docker, *or* Python 3.12 with [uv](https://docs.astral.sh/uv/). No GPU, no internet at run time.

### 1. One-command demo

Starts its own sandbox and broker, runs everything below, prints PASS/FAIL per part, and cleans up (about a
minute):

```bash
# with Docker (no Python needed; runs with networking disabled)
docker build -t zerotrust-broker .
docker run --rm --network none zerotrust-broker sh -c "exec uv run --no-sync python -m zerotrust_broker.demo"

# or with uv
uv sync
uv run python -m zerotrust_broker.demo
```

It shows the Bronze milestone, a prompt-injection attack and a data-exfiltration attempt stopped in real time,
all four outcomes with explanations, and the audit verifier catching an edited, a deleted and a truncated log.

### 2. Full stack with Docker Compose

```bash
docker compose up -d --build                    # sandbox tool server + broker on http://127.0.0.1:8200/mcp
docker compose exec tools uv run --no-sync sentinel check --broker http://broker:8200/mcp --suite bronze
docker compose exec tools uv run --no-sync sentinel check --broker http://broker:8200/mcp --suite full
docker compose down
```

The audit log is written to `./audit/docker/audit.jsonl` on the host; verify it with `uv run python -m zerotrust_broker.audit verify audit/docker/audit.jsonl`.

### 3. Local development (three terminals)

```bash
uv sync
uv run sentinel tools                                         # 1: the sandbox company
uv run sentinel broker --module zerotrust_broker.broker       # 2: this broker
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze   # 3: score it
```

Other suites: `--suite benign`, `--suite full` (all public attacks), `--suite smoke`. Live model:
`--model ollama:gemma4:e4b-it-q4_K_M` (needs [Ollama](https://ollama.com)). Every injection style at once:
`PYTHONPATH=. bash redteam/sweep.sh` (start the tool server with `--hidden-module redteam.zt_redteam`).

## Configuration

The broker reads its configuration only from environment variables:

| Variable | Purpose | Default |
|---|---|---|
| `SENTINEL_BROKER_TOKEN` | Credential for the tool server (never given to agents) | `.sentinel/broker.token` |
| `SENTINEL_UPSTREAM_URL` | Tool server MCP URL | `http://127.0.0.1:8100/mcp` |
| `SENTINEL_APPROVER_URL` | Step-up approver | `http://127.0.0.1:8102/approve` |
| `SENTINEL_CATALOG_DIR` | Catalogue with agent tokens and resource classifications | bundled catalogue |
| `SENTINEL_BROKER_HOST` / `SENTINEL_BROKER_PORT` | Where the broker listens | `0.0.0.0` / `8200` in the container |
| `ZT_POLICY_PATH` | Live policy file (hot reload) | `zerotrust_broker/policy.yaml`; `/policy/policy.yaml` in the container |
| `ZT_AUDIT_LOG` | Audit log path | `audit/audit.jsonl`; `/audit/audit.jsonl` in the container |
| `ZT_AUDIT_KEY` | Audit signing key (generated at first start) | `.zt-keys/`; `/keys/` in the container |

### Changing policy at runtime

Edit the policy file while the broker runs (`docker compose cp broker:/policy/policy.yaml .`, edit it, then
`docker compose cp policy.yaml broker:/policy/policy.yaml`; or a mounted
folder). It is re-read within a second, validated, and the reload is written to the audit log; an invalid edit
is rejected and the previous policy stays in force. New requirements can first run in `mode: shadow`, which
logs what they would do without enforcing them. Catalogue changes (a reclassified resource, a new agent) also
apply live, are audited, and sensitivity downgrades are flagged.

The policy can express the kinds of requirement the finale issues: new agents, reclassification
(`classification_overrides`), approval thresholds on any numeric argument (`approval_thresholds`, e.g. payments
above 5,000), who may use which resource (`resource_rules`, with `only_external` for "inside the company only"),
and budgets. **[docs/RUNBOOK.md](docs/RUNBOOK.md)** has a copy-paste recipe for each. Rehearse with
`uv run python -m zerotrust_broker.drill`: it applies six such changes to a running broker and checks each one
(new threshold, reclassification, onboarding, shadow then enforce, a rejected bad edit, a flagged catalogue
downgrade), each taking effect in under half a second.

## Audit log and SOC dashboard

```bash
uv run python -m zerotrust_broker.audit verify audit/audit.jsonl            # exit 0 = intact
uv run python -m zerotrust_broker.audit show audit/audit.jsonl              # human-readable
uv run python -m zerotrust_broker.audit export audit/audit.jsonl --format ocsf --out siem.ndjson   # or ecs
uv run python -m zerotrust_broker.dashboard --port 8300                     # http://127.0.0.1:8300
```

One JSON Lines record per tool call, hash-chained and Ed25519-signed with an anchored head, so changes,
deletions, insertions, reordering, truncation and forged re-hashing are all detected. Every record carries
OWASP LLM Top 10, OWASP Agentic AI and MITRE ATLAS tags.

## Project structure

```
zerotrust_broker/     the broker: decide/inspect hooks, rules, detector, audit log, dashboard, demo, tests
  policy.yaml         per-agent least-privilege policy, business rules, budgets (hot reload)
  THREAT_MODEL.md     22 threats mapped to OWASP LLM, OWASP Agentic AI and MITRE ATLAS
redteam/              our own unseen tasks and attacks, and the sweep over every injection style
training/             real-world detector evaluation, optional classifier training (data not committed)
docs/                 architecture, sandbox guide, broker and audit contracts, problem statement
src/sentinel_sandbox/ the organisers' Sentinel Sandbox (unmodified)
tests/                the sandbox's own tests
Dockerfile            the broker container; docker-compose.yml runs it with the sandbox
```

## Testing

```bash
uv run pytest -q zerotrust_broker/tests      # broker: 89 tests, about 2 s
uv run pytest -q tests                       # sandbox
```

CI runs the tests, the end-to-end demo, and the container build with an offline demo on every push.

## Documentation

- [Round 3 runbook](docs/RUNBOOK.md): applying new requirements while everything runs
- [Architecture](docs/ARCHITECTURE.md): components, trust boundaries, call sequence, decision pipeline
- [Broker reference](zerotrust_broker/README.md): every rule, how scores combine, results, known limits
- [Threat model](zerotrust_broker/THREAT_MODEL.md): assets, adversaries, threats, controls, residual risks
- [Sentinel Sandbox guide](docs/SENTINEL_SANDBOX.md), [broker contract](docs/broker-contract.md),
  [audit contract](docs/audit-contract.md), [metrics](docs/metrics.md)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## Team

Built by Team Sentinel for Techfest 2026-27 × Zscaler (repository maintained by [@Dhruthidhar](https://github.com/Dhruthidhar)).

## License and credits

MIT, see [LICENSE](LICENSE). The Sentinel Sandbox in `src/` is © Zscaler, Inc. (MIT) and builds on
[AgentDojo](https://github.com/ethz-spylab/agentdojo) (MIT) and the [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk) (MIT); see [NOTICE](NOTICE). The broker uses [PyYAML](https://pyyaml.org) (MIT) and [cryptography](https://cryptography.io) (Apache 2.0 / BSD). Real-world test sets used
for evaluation only, never committed or used in rules: LLMail-Inject (Microsoft), InjecAgent (UIUC), BIPIA
(Microsoft).
