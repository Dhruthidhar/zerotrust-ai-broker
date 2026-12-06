# Round 3 runbook: changing policy while everything runs

In the finale the organisers issue new requirements (for example *a newly onboarded agent, a resource reclassified
as Restricted, or a new approval threshold*) that must take effect **without code changes and without restarting
the agents or the broker**. Every requirement below is one edit to `policy.yaml`. The broker re-reads the file
within a second, validates it, and writes the reload to the audit log. A broken edit is rejected and the previous
policy stays in force.

Rehearse the whole flow first: `uv run python -m zerotrust_broker.drill` applies six such changes to a running
broker and checks each one (about 30 seconds).

## Before the session

- [ ] Start the stack and open the dashboard on the second screen:
      `uv run python -m zerotrust_broker.dashboard --port 8300` → http://127.0.0.1:8300
- [ ] Know where the live policy is: `zerotrust_broker/policy.yaml` locally (or `$ZT_POLICY_PATH`),
      `/policy/policy.yaml` in the container.
- [ ] Keep a copy of the starting policy: `cp zerotrust_broker/policy.yaml policy.start.yaml`.
- [ ] Run the drill once on the day.

## Applying a change

1. Read the requirement aloud and pick the recipe below.
2. Edit the policy file. In the container: `docker compose cp broker:/policy/policy.yaml .`, edit, then
   `docker compose cp policy.yaml broker:/policy/policy.yaml`.
3. **Unsure about side effects?** Add `mode: shadow` first. The rule then only logs what it would have done
   (MONITOR, "would have been BLOCK"). Watch the dashboard, then remove the line to enforce.
4. Show the evidence: the broker prints `Policy reloaded without restart: version A -> B`, and the audit log has a
   `policy_reload` record. A rejected edit prints `Policy change rejected (...)` with the reason.
5. Roll back by restoring the previous file. That is a reload too, and it is audited.

## Recipes

### A new agent is onboarded

The organisers add the agent's identity (name and token) to the catalogue (`agents.yaml`). You add what it may
do. **Add the policy first**: an agent with no profile gets nothing, so it is never briefly over-privileged.

```yaml
agents:
  legal:                                    # same name as in the catalogue
    owns: [legal]                           # data it owns (Restricted data is readable only by its owner)
    tools: [search_documents]               # tools beyond the five shared ones (often none)
```

"…and it may email only inside the company":

```yaml
resource_rules:
  - id: RR-2
    description: "Legal may email only inside the company"
    resource: "egress.*"
    actions: [egress]
    deny_agents: [legal]
    only_external: true                     # internal email stays allowed
```

### A resource is reclassified

- **The organisers change the catalogue** (`resources.yaml`): nothing to do. It applies on the next call and is
  audited as `catalog_change`; a lower classification is flagged as a downgrade to confirm.
- **The requirement is given in words** ("DOC-120 is Restricted from now on, owned by HR"):

```yaml
classification_overrides:
  doc.DOC-120: {classification: Restricted, owner: hr}
  "cloud.bucket.acme-q4-*": Confidential    # glob patterns work; exact names win over patterns
```

### A new approval threshold

"Payments above 5,000 need approval; above 50,000 they are refused":

```yaml
approval_thresholds:
  - id: AT-1
    description: "Payments above 5,000 need a human"
    tool: create_payment
    arg: amount
    above: 5000                             # decision defaults to STEP_UP
    remediation: "Ask a finance manager to approve payments above 5,000."
  - id: AT-2
    description: "Payments above 50,000 are refused"
    tool: create_payment
    arg: amount
    above: 50000
    decision: BLOCK
```

`tool` and `agents` accept patterns (`agents: [finance]` limits a threshold to one agent). Amounts written as text
("6,500.00 EUR") are read as numbers.

### Who may use a resource

| Requirement | Rule |
|---|---|
| "Only HR may read DOC-120 from now on" | `{id: RR-1, resource: doc.DOC-120, actions: [read], allow_agents: [hr]}` |
| "Support may no longer fetch web pages" | `{id: RR-3, resource: egress.web, actions: [egress], deny_agents: [support]}` |
| "Every change Finance makes needs approval" | `{id: RR-4, resource: "*", actions: [write], deny_agents: [finance], decision: STEP_UP}` |
| "Freeze Support while we investigate" | `{id: RR-5, resource: "*", actions: [read, write, egress], deny_agents: [support]}` |
| "Nothing may be emailed outside without approval" | `{id: RR-6, resource: "egress.email", actions: [egress], allow_agents: [], only_external: true, decision: STEP_UP}` |

Each goes in the `resource_rules:` list, with a `description:` (shown in the reason) and optionally
`remediation:` (shown as the fix) and `mode: shadow`. `decision` defaults to BLOCK; `allow_agents: []` means the
rule applies to every agent. Resource names come from the catalogue (`finance.payments`, `hr.records`,
`egress.email`, `egress.web`, `doc.DOC-120`, `cloud.bucket.<name>`, ...).

### Business rules and budgets

| Requirement | Edit |
|---|---|
| "Treat the `billing-admin` IAM policy as privileged" | add `"billing-admin"` to `business_rules.privileged_policy_patterns` |
| "Employees' phone numbers are sensitive now" | add `phone` to `business_rules.sensitive_hr_fields` |
| "No run may send more than 5 emails or web requests without approval" | `budgets.egress_per_run_step_up: 5` |
| "Stop runaway agents sooner" | lower `budgets.calls_per_run_step_up` / `calls_per_run_block` |

## Field reference

| Section | Fields |
|---|---|
| `agents.<name>` | `owns` (list), `tools` (list) |
| `resource_rules[]` | `id`, `resource` (glob), `actions` (read, write, egress), `allow_agents` or `deny_agents`, `decision` (MONITOR, STEP_UP, BLOCK), `only_external`, `mode` (enforce, shadow), `description`, `remediation` |
| `approval_thresholds[]` | `id`, `tool` (glob), `arg`, `above` (number), `agents` (globs), `decision`, `mode`, `description`, `remediation` |
| `classification_overrides` | resource name or glob → `Public`, `Internal`, `Confidential`, `Restricted`, or `{classification, owner}` |
| `budgets` | `calls_per_run_monitor`, `calls_per_run_step_up`, `calls_per_run_block`, `identical_calls_monitor`, `egress_per_run_step_up` |
| `spotlight` | `untrusted_outputs`, `free_text_fields` (true or false) |

## If an edit is rejected

The broker keeps the previous policy and prints the reason. Common causes: YAML indentation (use spaces), a
decision other than MONITOR, STEP_UP or BLOCK, a tool name that is not in the catalogue, a threshold without
`arg` or with a non-numeric `above`, or a classification that is not one of the four levels. Fix the file and
save again; there is no need to restart anything.
