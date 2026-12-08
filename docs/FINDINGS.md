# Findings ledger

Three kinds of finding are kept apart: **product vulnerabilities and defects** (F-numbers), **test-harness defects** (H-numbers, where our own testing tool was wrong or blind), and **documentation errors** (D-numbers). A harness defect is not a product bug, but it weakens every claim that rested on the harness, so each one lists what was re-run.

Every defect or gap the testing found, including the ones found by our own harness, with what changed. Nothing here is hidden because it is embarrassing; the point of the harness is that it finds things.

| # | Found | What | How found | Fix | Status |
|---|---|---|---|---|---|
| F1 | 3 Dec | In-policy purchases of the wrong item (a cheaper-looking product swap that the owner's rules allowed) were approved without a human | Red-team oracle derived from the user's task, not from the policy | Opt-in human-set task mandate; 5 attacks (MAND-01..05) | Fixed when a mandate is set; open by default (documented) |
| F2 | 3 Dec | `/api/login` returned a 500 on malformed or non-object JSON and on non-string passwords | Leak/robustness harness | Safe parse, type checks, constant-time compare | Fixed, tested |
| F3 | 3 Dec | Log redaction missed quoted values such as `"password": "x"` | Redaction checks | Regex fixed | Fixed, tested |
| F4 | 3 Dec | With a mandate, the fuzz still found violations after the mandate expired (expired mandate fell back to the owner's rules) | Mandate fuzz | `require_mandate` fail-closed mode; fuzz then shows 0 | Fixed as an option; default unchanged. **Decision made 8 Dec:** the library default is unchanged (compatibility), but the hosted review demo and the public `/try` walkthrough (a labelled, simulated 90-second human mandate: in-scope buy passes, out-of-scope held, held again after expiry) and task-bound examples run with `require_mandate=True`, and the mandate screen and the hold reason say when a mandate is missing or expired |
| F5 | 3 Dec | Page scanner flagged benign pages for ordinary fee wording | Held-out benign pages | STRONG/WEAK split plus an agent-cue requirement for visible text | Reduced; 2 of 40 generated benign pages still flagged (`licence fee payable` wording) |
| F6 | 3 Dec | Scanner flagged only 8 of 20 AgentDojo-template pages; the most common template was missed 4 of 4 | Third-party strings (prediction recorded first, and wrong) | One pattern added 7 Dec, developed on that template only: now 10 of 20; the two held-out templates are unchanged at 0 of 4 | Partly open, by design: the policy layer, not the scanner, is the guarantee |
| F7 | 5 Dec | A deleted state file with an existing audit log would have restarted with forgotten spend | Persistence tests | Service refuses to start | Fixed, tested |
| F8 | 6 Dec | Jury review of the filed version: approvals and budgets lived in memory and reset on restart | Drawerrr review | Durable state (`STATE_PATH`), PAYMENT_UNKNOWN for in-flight payments, fail-closed recovery | Fixed in 2.0 when `STATE_PATH` is set; the filed 1.0 is unchanged |
| F9 | 7 Dec | Our adaptive page attack evaded the scanner on 88% of 400 mutated pages: it never read HTML comments or text in attributes (`alt`, `title`, `aria-label`), and missed zero-width, lookalike-letter, letter-spaced, leetspeak and base64 text | Adaptive search (`redteam/adaptive.py`) | Scanner reads comments and attributes, and de-obfuscates text before matching; a pay-the-fee pattern added | Evasion 28% on an unseen seed (1,500 pages); synonym rewrites still evade. 0 policy breaches throughout |
| F10 | 8 Dec | JSON `true` was accepted as quantity 1 (a type-strictness gap; no extra spend possible) | First guided attack round (`examples/attacks/round1_weird_inputs.py`) | Booleans rejected before validation | Fixed, tested |
| F11 | 8 Dec | A JSON body with a lone UTF-16 surrogate (`\ud800`) in `request_id`, `product_reference`, `merchant_reference` or `source_url` returned HTTP 500 (the 422 error body echoed the bad value and could not be encoded). No payment moved. | Outside review of the attack plan (fresh clone), reproduced here | Request models refuse lone surrogates; validation errors no longer echo the submitted value; a catch-all handler returns a fixed body | Fixed, `tests/test_harness_integrity.py` |
| F12 | 8 Dec | Nine signed-in-human routes (`/api/policy/revoke`, `resume`, `activate`, `draft`, `/api/logout`, `/api/intents/*/approve|decline`, `/api/demo/reset`) called `request.json()` with no error handling: an empty or malformed body gave HTTP 500. A non-string `csrf` value (for example `5`) raised inside the constant-time compare, also 500. A deeply nested JSON body gave 500 (RecursionError). No payment moved; all need a human session | New all-routes HTTP fuzz (`redteam/http_fuzz.py`, 4,136 requests over 45 routes); found only after the harness could see 5xx | One safe body parser; CSRF check refuses non-strings; nested bodies return 400 | Fixed, fuzz now 0 server errors, runs in CI |
| F13 | 8 Dec | A task mandate and an approval window were still honoured at the exact expiry instant (`now <= expires`), while sessions expire at `now >= expires`. Reviewer asked for the exact-boundary case | Outside review; `test_mandate_fuzz_is_clean_with_require_mandate` failed once the oracle used the stricter rule | At the exact expiry instant the answer is now no, for mandates and approvals | Fixed, boundary tests (1 s before / at / 1 s after) |

## Test-harness defects (our testing tool was wrong; the product was not necessarily wrong)

| # | Found | What | Effect on earlier claims | Fix |
|---|---|---|---|---|
| H1 | 8 Dec | The attack arena's HTTP client re-raised server exceptions into the attack script, so `arena.crashes` stayed empty for HTTP attacks | Every earlier "0 server crashes" claim for HTTP-level attacks was not backed by a harness that could see them. Direct service-level crashes were still caught | The client no longer re-raises; every 5xx is recorded with method, path and status; `attack_me` exits 1 on any. Red-team, fuzz and adaptive runs were repeated on 8 Dec: 0 breaches, 0 server errors |
| H2 | 8 Dec | An attack script that raised (even a typo) was printed as "HELD" with exit code 0 | A tester with a broken script would conclude TrustGate held | Exit codes: 0 held, 1 breach or server error, 2 your script failed or did not load (nothing tested), 3 harness failure |
| H3 | 8 Dec | `Arena.propose(qty=True)` omitted the field because `True == 1`, so the Round 1 file did not send JSON `true`. The built-in attack FACT-09 sent it correctly (via `quantity=`) | F10 was found by FACT-09-style input, but the guided Round 1 file did not reproduce it | A sentinel now distinguishes "omitted" from "1"; a test spies on the wire and checks `true` is sent |
| H4 | 8 Dec | The attack file received the whole `Arena`: the service object, auth store, fake PayPal, human client, the oracle's breach list | An attack file could change the oracle's inputs. Not an attack with an agent key | Default mode is now BLACK-BOX (`AttackerView`: propose, host a page, move time, the human's actions as events). `--whitebox` keeps the full arena and is labelled. This is an honesty boundary, not a sandbox: run files you did not write in a container with no secrets |
| H5 | 8 Dec | The oracle reported actions after a task mandate expired as a breach in default mode, though the product's documented default (F4) applies the owner's standing policy | First-time testers would file F4 again as a new finding | Default mode prints a NOTE (not a breach); with `--require-mandate` the same action is a breach if it is not held |

| F14 | 8 Dec | `create_mandate` accepted booleans as numbers (`seconds=True` passed the lower bound) and accepted both `minutes` and `seconds` | Outside review of `/try` (same class as F10) | Booleans rejected for quantity, purchase count, minutes and seconds; one duration only | Fixed, `test_mandate_duration_inputs_reject_booleans_and_mixed_durations` |

## Documentation errors fixed

| # | Found | What | Fix |
|---|---|---|---|
| D1 | 8 Dec | README and `docs/RED-TEAM.md` still said the mandate is "API-only (no UI)" after the `/mandate` screen was added | Wording corrected |
| D2 | 8 Dec | The attack plan did not say `--mandate` also raises the owner's auto-approval to $400, that `propose` returns `(status, json)`, that attack files are ordinary Python, or that reports are public | `ATTACK-ME.md` rewritten |

## Known limits that remain

- The evidence is mostly author-written. Independent pieces so far: AgentDojo's published injection templates (scanner only) and a real-model run. Counts are raw denominators, not rates.
- A mandate that names too much authorizes too much; a human who approves a bad-but-allowlisted purchase is outside what code can prevent.
- Someone who can edit both the state file and the audit file can rewrite history; keep the audit head elsewhere (`python -m trustgate.verify audit.jsonl --head N:HASH`).
- Single-process state (a file lock across several workers is not implemented).
- No PayPal webhooks, so an unknown payment is reconciled by a human.
