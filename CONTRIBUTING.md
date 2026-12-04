# Contributing

## Set up

```bash
uv sync                                   # Python 3.12, all dependencies pinned in uv.lock
uv run pytest -q zerotrust_broker/tests   # broker tests, about 2 s
uv run python -m zerotrust_broker.demo    # end-to-end check, about a minute
```

## Workflow

1. Branch from `main` (`feature/<topic>` or `fix/<topic>`); never commit straight to `main`.
2. Keep each pull request to one change, with tests. CI must be green: unit tests, the end-to-end demo, and
   the container build with the offline demo.
3. Write commit messages in the imperative ("Add BR-8 misdirected-payment rule"), with a body that says why.

## Rules for detection changes

- **No sandbox data or attack wording in rules.** Detection must not mention record ids, accounts, recipients,
  document ids or phrases from the public attacks. Use generic features (who is addressed, what is asked, where
  data goes) and the catalogue's classifications and tool mappings. This is a competition rule as well.
- **Every new feature needs both kinds of test**: attacks it must catch and normal text it must not flag
  (`BENIGN` in [`test_injection.py`](zerotrust_broker/tests/test_injection.py)).
- **Prefer STEP_UP to BLOCK** for signals that can fire on legitimate work: a wrong STEP_UP costs one approval,
  a wrong BLOCK breaks the task.
- After a change, check for false alarms and regressions:

```bash
uv run python -I training/realworld_eval.py        # real-world attack and benign sets (data downloaded locally)
PYTHONPATH=. bash redteam/sweep.sh                 # every injection style over 285 attacked pairs (~35 min)
```

## Code style

Standard library first, small modules, type hints, docstrings that say *why*. Every decision path must produce a
plain-language reason, a rule id and a remediation.
