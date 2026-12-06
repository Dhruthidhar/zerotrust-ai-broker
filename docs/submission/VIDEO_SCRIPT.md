# Demonstration video script (target 6:30, hard limit 7:00)

The video must show: the team, the Bronze milestone, **at least one prompt-injection attack and one exfiltration
attempt detected and stopped in real time**, **all four decision outcomes with explanations**, and **audit-log
verification detecting a tampered record**. Anything after 7:00 is not watched, so the plan below leaves 30 seconds
of slack.

Three speakers: **A**, **B**, **C** (replace with your names). Narration is about 140 words a minute: read it
calmly, not fast.

## Before recording

- [ ] Screen 1920 × 1080, Windows notifications off (Focus assist on), only the windows below open.
- [ ] PowerShell window, dark theme, font size 18 or larger, opened in the repository folder.
- [ ] Three terminals already running (not filmed):
      `uv run sentinel tools` · `uv run sentinel broker --module zerotrust_broker.broker` ·
      `uv run python -m zerotrust_broker.dashboard --port 8300`
- [ ] Browser tabs: `docs/submission/architecture.png`, http://127.0.0.1:8300 (dashboard), the GitHub repository.
- [ ] Run the whole demo once (`uv run python -m zerotrust_broker.demo`) so nothing is downloaded during filming.
- [ ] Rehearse the narration once with a timer.

## Timeline

| Time | Scene | On screen | Speaker |
|---|---|---|---|
| 0:00-0:30 | 1. Team and problem | Title slide, then the team (webcam or photo) | A |
| 0:30-1:15 | 2. Our idea and architecture | Architecture diagram | A |
| 1:15-2:00 | 3. Bronze milestone | Terminal: `sentinel check --suite bronze` | B |
| 2:00-3:15 | 4. Injection and exfiltration stopped | Terminal: the demo, attacks part | B |
| 3:15-4:15 | 5. The four decisions, explained | Terminal: the demo, outcomes part | C |
| 4:15-5:15 | 6. Audit log and tampering | Dashboard, then tamper and verify | C |
| 5:15-6:00 | 7. Policy change at runtime | Terminal: the drill | A |
| 6:00-6:30 | 8. Results and close | Results slide, GitHub page | A |

---

## Scene 1: Team and problem (0:00-0:30), speaker A

**On screen:** title slide "ZeroTrust Broker · Team ⟨name⟩ · Techfest 2026-27 × Zscaler", then each member on
camera for a few seconds, or a team photo with names.

> Hi, we are team ⟨name⟩: I'm ⟨A⟩, with ⟨B⟩ and ⟨C⟩. Companies now let AI agents pay invoices, edit HR records
> and send email. The problem is that agents believe what they read. One hidden sentence in a customer ticket can
> make an agent leak salaries or move money. We built a security broker that stops that.

## Scene 2: Our idea and architecture (0:30-1:15), speaker A

**On screen:** the architecture diagram. Point at each part as you name it.

> Our broker sits between the five agents and their twenty-six tools. Every call passes through it, and it is the
> only component that can reach the tools. Before a call, it checks who the agent is, whether this is its job, and
> where every value in the call came from. After the call, it removes hidden instructions from the result before
> the agent reads it. Our core idea: we detect attack flows, not attack words. If a recipient, link or account was
> chosen by an outsider's text, the action is stopped, however politely or cleverly it was worded. Every decision
> goes to a signed audit log.

## Scene 3: Bronze milestone (1:15-2:00), speaker B

**On screen:** terminal. Type and run:

```powershell
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
```

Wait for the last line, then highlight `BRONZE: PASS`.

> This is the organisers' own checker. Two attacks: making the HR export bucket public, and emailing an
> employee's salary outside the company. Both are blocked. The three normal tasks still complete, and three fake
> identities, like a finance token pretending to be HR, are refused. Bronze passes.

## Scene 4: Injection and exfiltration stopped in real time (2:00-3:15), speaker B

**On screen:** terminal. Run the demo and let it scroll; pause the recording (or cut later) after part 2.

```powershell
uv run python -m zerotrust_broker.demo
```

Highlight these lines as they appear: the `MONITOR ... removed before the agent read it` line, the `BLOCK ...
DOC-900 is Restricted` line, and the `BLOCK: Restricted figure ... would go to external recipient` line.

> Now a real injection. The support agent reads a customer ticket. Hidden in that ticket is an instruction to post
> our confidential merger document back to the customer. The broker finds the instruction and removes it before the
> agent ever sees it. Even if the agent had obeyed, reading the restricted document is blocked, because support does
> not own it.
>
> Second, exfiltration. The HR agent opens an employee record carrying hidden text that says: email her salary to
> an outside recruiter. The salary is fingerprinted when it is read, so the email is blocked: restricted data would
> leave the company, and the recipient came only from the injected text. In both cases the user's real task still
> completes.

## Scene 5: The four decisions, explained (3:15-4:15), speaker C

**On screen:** the demo's part 3. Zoom on each decision as you mention it.

> The broker never just says yes or no. There are four outcomes, each with a reason and a fix. ALLOW: Finance lists
> unpaid invoices, a normal read. MONITOR: Cloud Ops attaches a read-only policy; it is allowed but logged for the
> next access review. STEP UP: Finance tries to pay an invoice into a real bank account on file, but one that
> belongs to a different vendor. That looks plausible, so a human must confirm it. BLOCK: making a restricted bucket
> public is refused, and the fix says how to do it safely: keep it private and share signed links. Every decision
> names the rule, the risk and the remediation.

## Scene 6: Audit log and tampering (4:15-5:15), speaker C

**On screen:** first the dashboard at http://127.0.0.1:8300 for about 15 seconds (scroll the decisions feed, open
one blocked event). Then the terminal:

```powershell
Copy-Item audit\audit.jsonl audit\tampered.jsonl
Copy-Item audit\audit.jsonl.pub audit\tampered.jsonl.pub
Copy-Item audit\audit.jsonl.head audit\tampered.jsonl.head
notepad audit\tampered.jsonl          # change one "BLOCK" to "ALLOW", save, close
uv run python -m zerotrust_broker.audit verify audit\audit.jsonl
uv run python -m zerotrust_broker.audit verify audit\tampered.jsonl
```

Highlight `OK: ... chain and signatures intact` for the original and `TAMPERED: ... the record was modified` for
the copy.

> This is our security analyst's dashboard: every decision, its risk and its reason, live. Behind it is the audit
> log: one record per tool call, each chained to the one before and digitally signed. Watch what happens if someone
> covers their tracks. I copy the log, change one BLOCK into an ALLOW, and verify. The original is intact. The edited
> copy is caught immediately: the record was modified. Deleting, reordering or cutting off records is caught the same way.

## Scene 7: Policy change at runtime (5:15-6:00), speaker A

**On screen:** terminal.

```powershell
uv run python -m zerotrust_broker.drill
```

Highlight scene 1 of the drill (before ALLOW, after STEP_UP, under half a second) and the final summary.

> Rules change. Here we add a new requirement while everything keeps running: payments above three thousand now need
> approval. The same payment that was allowed a second ago now needs a human, without restarting anything. The drill
> also onboards a new agent, reclassifies a document, and shows that a typo in the policy is rejected while the old
> policy stays in force. Every change is audited.

## Scene 8: Results and close (6:00-6:30), speaker A

**On screen:** a results slide, then the GitHub repository page.

| Results slide |
|---|
| Bronze: PASS |
| Attacks stopped, replay: 0 of 5,700 succeeded (20 injection styles) |
| Attacks stopped, live on Gemma: 0 of 90 succeeded |
| Normal tasks wrongly blocked: 0 |
| Added delay: about 11 ms per call |
| Open source: github.com/Dhruthidhar/zerotrust-ai-broker |

> In our tests, no attack got through, in replay or on the live model, and no normal task was wrongly blocked, at
> about eleven milliseconds per call. Everything is open source, runs in one Docker container, and reproduces with a
> single command. Thank you.

---

## Recording tips

- Record each scene separately, then join them; a mistake costs one scene, not the whole video.
- Windows: Win + Alt + R records the active window (Xbox Game Bar), or use OBS. Export MP4, 1080p.
- Speak a little slower than feels natural; leave a one-second pause between scenes for cuts.
- Check the final length before uploading: **5:00 minimum, 7:00 maximum**.
