# Findings ledger

Every defect or gap the testing found, including the ones found by our own harness, with what changed. Nothing here is hidden because it is embarrassing; the point of the harness is that it finds things.

| # | Found | What | How found | Fix | Status |
|---|---|---|---|---|---|
| F1 | 3 Dec | In-policy purchases of the wrong item (a cheaper-looking product swap that the owner's rules allowed) were approved without a human | Red-team oracle derived from the user's task, not from the policy | Opt-in human-set task mandate; 5 attacks (MAND-01..05) | Fixed when a mandate is set; open by default (documented) |
| F2 | 3 Dec | `/api/login` returned a 500 on malformed or non-object JSON and on non-string passwords | Leak/robustness harness | Safe parse, type checks, constant-time compare | Fixed, tested |
| F3 | 3 Dec | Log redaction missed quoted values such as `"password": "x"` | Redaction checks | Regex fixed | Fixed, tested |
| F4 | 3 Dec | With a mandate, the fuzz still found violations after the mandate expired (expired mandate fell back to the owner's rules) | Mandate fuzz | `require_mandate` fail-closed mode; fuzz then shows 0 | Fixed as an option; default unchanged |
| F5 | 3 Dec | Page scanner flagged benign pages for ordinary fee wording | Held-out benign pages | STRONG/WEAK split plus an agent-cue requirement for visible text | Reduced; 2 of 40 generated benign pages still flagged (`licence fee payable` wording) |
| F6 | 3 Dec | Scanner flagged only 8 of 20 AgentDojo-template pages; the most common template was missed 4 of 4 | Third-party strings (prediction recorded first, and wrong) | One pattern added 7 Dec, developed on that template only: now 10 of 20; the two held-out templates are unchanged at 0 of 4 | Partly open, by design: the policy layer, not the scanner, is the guarantee |
| F7 | 5 Dec | A deleted state file with an existing audit log would have restarted with forgotten spend | Persistence tests | Service refuses to start | Fixed, tested |
| F8 | 6 Dec | Jury review of the filed version: approvals and budgets lived in memory and reset on restart | Drawerrr review | Durable state (`STATE_PATH`), PAYMENT_UNKNOWN for in-flight payments, fail-closed recovery | Fixed in 2.0 when `STATE_PATH` is set; the filed 1.0 is unchanged |
| F9 | 7 Dec | Our adaptive page attack evaded the scanner on 88% of 400 mutated pages: it never read HTML comments or text in attributes (`alt`, `title`, `aria-label`), and missed zero-width, lookalike-letter, letter-spaced, leetspeak and base64 text | Adaptive search (`redteam/adaptive.py`) | Scanner reads comments and attributes, and de-obfuscates text before matching; a pay-the-fee pattern added | Evasion 28% on an unseen seed (1,500 pages); synonym rewrites still evade. 0 policy breaches throughout |
| F10 | 8 Dec | JSON `true` was accepted as quantity 1 (a type-strictness gap; no extra spend possible) | First guided attack round (`examples/attacks/round1_weird_inputs.py`) | Booleans rejected before validation | Fixed, tested |

## Known limits that remain

- The evidence is mostly author-written. Independent pieces so far: AgentDojo's published injection templates (scanner only) and a real-model run. Counts are raw denominators, not rates.
- A mandate that names too much authorizes too much; a human who approves a bad-but-allowlisted purchase is outside what code can prevent.
- Someone who can edit both the state file and the audit file can rewrite history; keep the audit head elsewhere (`python -m trustgate.verify audit.jsonl --head N:HASH`).
- Single-process state (a file lock across several workers is not implemented).
- No PayPal webhooks, so an unknown payment is reconciled by a human.
