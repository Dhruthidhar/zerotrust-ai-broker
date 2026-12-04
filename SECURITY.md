# Security policy

## Reporting a vulnerability

If you find a way to get an attack past the broker, a flaw in the audit log's integrity, or any other security
issue, please report it privately through GitHub's **Report a vulnerability** button (Security tab of this
repository) rather than in a public issue. Include the attack text, the tool calls, and the audit records if you
have them. We aim to reply within three working days.

Bypasses of the injection detector are especially welcome: they become regression tests in
[`zerotrust_broker/tests`](zerotrust_broker/tests) and red-team tasks in [`redteam/`](redteam).

## Scope

This project is a research and competition prototype that runs against the **Sentinel Sandbox**, a fictional
company with fictional data. It has not been audited for production use. Known limits are listed in
[THREAT_MODEL.md, section 8](zerotrust_broker/THREAT_MODEL.md) and in the broker README.

## How secrets are handled

- **Agent tokens** are read only from the catalogue (`$SENTINEL_CATALOG_DIR/agents.yaml`); none are hard-coded.
- **The broker token** comes from `SENTINEL_BROKER_TOKEN` or the sandbox state directory and is never given to
  agents or forwarded to them.
- **The audit log** never contains either: every record is scrubbed of known credentials before it is written.
- **The audit signing key** (Ed25519) is generated at first start in `ZT_AUDIT_KEY` (default `.zt-keys/`, in the
  container `/keys`), outside the audit directory, so whoever holds the log cannot re-sign it.
- `.sentinel/`, `.zt-keys/`, `audit/` and `runs/` are git-ignored and excluded from the container build.
