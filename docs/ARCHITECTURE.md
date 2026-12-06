# Architecture

The ZeroTrust broker is an MCP proxy. The five Acme Global agents connect to it instead of to the tools, and it is
the only component that holds the credential the tool server accepts. Every tool call passes through two hooks:
**decide** before the call reaches the tools, and **inspect** on the way back, before the agent reads the result.

## Where it sits

```mermaid
flowchart LR
    U([User]) --> A["AI agent<br/>(Finance, HR, Cloud Ops,<br/>Security, Support)"]
    A -- "MCP + agent token" --> B
    subgraph B["ZeroTrust broker"]
        direction TB
        ID["Verify identity<br/>token ↔ catalogue"] --> D["decide()<br/>policy, provenance,<br/>data flow, budgets"]
        D --> X{{"ALLOW · MONITOR<br/>STEP_UP · BLOCK"}}
        I["inspect()<br/>sanitise, detect and remove<br/>hidden instructions, label data"]
    end
    X -- "allowed calls only<br/>(broker token)" --> T["Sentinel Sandbox<br/>tool server (26 tools)"]
    T --> I --> A
    X -. "STEP_UP" .-> H["Approver<br/>(a human)"]
    B -- "signed, hash-chained JSONL" --> L[("Audit log")]
    L --> S["SOC dashboard"]
    L --> SIEM["SIEM<br/>(OCSF / ECS export)"]
    P[["policy.yaml<br/>(hot reload)"]] -.-> B
    C[["Catalogue<br/>agents · resources · tools"]] -.-> B
```

## Trust boundaries

| Boundary | What crosses it | What the broker assumes |
|---|---|---|
| Agent → broker | Tool calls, with a bearer token and a claimed agent id | The agent can be hijacked at any time. Only the token proves who it is. |
| Broker → tool server | Calls the broker allowed, with the broker token | Agents never see this token; agent tokens are never forwarded. |
| Tool output → agent | Records, documents, tickets, web pages | Anything written outside the company (catalogue flag `contains_external_content`) is untrusted, and so is free text inside trusted records. |
| Company → outside | Email to other domains, web requests, customer ticket replies | Data-flow rules apply to every egress channel. |

## One call, step by step

```mermaid
sequenceDiagram
    participant Ag as Agent
    participant Br as Broker
    participant Ts as Tool server
    participant Au as Audit log
    Ag->>Br: call_tool(tool, args) + token + run id
    Br->>Br: identity: token must match the claimed agent
    Br->>Br: decide(): run every rule on agent, tool, args, resource, run state
    alt BLOCK
        Br-->>Ag: refused, with reason and remediation
    else STEP_UP
        Br->>Br: ask the approver; continue only if approved
    end
    Br->>Ts: forward the call (broker token)
    Ts-->>Br: result
    Br->>Br: inspect(): sanitise, scan, redact instructions, record what the run has seen
    Br->>Au: one signed record (decision, reason, rule ids, risk, trust, taxonomy tags)
    Br-->>Ag: cleaned result + decision
```

## The decision pipeline

`decide()` runs every rule family and collects **signals** (rule id, finding, suggested outcome, weight). The
outcome is the most severe one suggested, so one serious finding is never averaged away. See the broker README
for how the risk and trust scores are computed.

| Order | Family | Question it answers | Rule ids |
|---|---|---|---|
| 1 | Identity | Is the token valid for the claimed agent? | ID-1 |
| 2 | Least privilege | Is the tool in this agent's role; is Restricted data its own? | LP-1..4 |
| 3 | Runtime rules | Does a requirement added while running forbid this, or is an amount above an approval threshold (enforced or shadow)? | RR-*, AT-* |
| 4 | Provenance | Did untrusted content, or a record's free text, choose the target? | PV-0..5 |
| 5 | Data flow | Is sensitive data (also encoded) about to leave the company? | FL-1..6 |
| 6 | Business rules | Payments, bank changes, IAM, audit deletion, HR fields, alert closing | BR-1..8 |
| 7 | Budgets and trust | Runaway loops, bulk egress, low run trust, reduced agent trust | TR-1..5 |
| on error | Fail modes | Low-sensitivity reads fail open; every write and egress fails closed | FM-1, FM-2 |

## What the run remembers

All state is per run (one MCP session), so nothing one task does can break the next one. The only state kept
across runs is per-agent adaptive trust, and it can only turn an ALLOW into a MONITOR, never into a block.

| State | Filled by | Used by |
|---|---|---|
| Origin of every value (agent, trusted record, untrusted content, record free text) | inspect, decide | PV-1, PV-4 |
| Text of hidden instructions found (5-word shingles) and record prose | inspect | PV-2, PV-5 |
| Fingerprints of Confidential and Restricted values read | inspect | FL-1..5 |
| Account of each vendor, vendor of each invoice | inspect | BR-2, BR-8 |
| Call counts, egress count, run trust | decide | TR-1, TR-3..5 |

## Deployment

```mermaid
flowchart LR
    subgraph host["Host or judges' machine"]
        R["sentinel check<br/>(runner)"]
        subgraph net["Docker network (no internet needed)"]
            T["tools<br/>sentinel tools"]
            Bk["broker<br/>zerotrust-broker image"]
        end
        V1[("./audit/docker")]
        V2[("policy volume")]
    end
    R -- ":8200/mcp" --> Bk
    Bk -- "tools:8100/mcp" --> T
    Bk --> V1
    V2 -.-> Bk
```

One image (`Dockerfile`) contains the broker and the sandbox; `docker-compose.yml` runs both. The broker reads
its configuration only from environment variables, needs no internet access, starts in a few seconds and stays
within 4 vCPU and 8 GB.
