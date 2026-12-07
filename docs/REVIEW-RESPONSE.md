# Response to the Drawerrr review

Reviewed: the filed `lk-nyoka/trustgate` (tag it `drawerrr-submission`), cloned and tested on a clean Linux machine, Python 3.13, 219 tests. That version is left as filed. Everything below is in `lk-nyoka/trustgate-2.0`.

| Review point | Status in 2.0 | Where |
|---|---|---|
| **Held back:** state in memory, so approvals and budgets reset on restart and allow spend the budget should have stopped | Fixed when `STATE_PATH` is set. Budgets, approvals, request IDs, mandates and policy status are restored; a payment in flight at a crash becomes `PAYMENT_UNKNOWN` and counts as spent; the service refuses to start if the state file is missing, rolled back or disagrees with the audit log. Not fixed on the free Render tier (disk wiped on redeploy). | `trustgate/persist.py`, `tests/test_persistence.py`, `docs/THREAT-MODEL.md`, `docs/FINDINGS.md` F7 F8 |
| **Held back:** the page scanner is heuristic, so a crafted page can slip past | True and stated. Measured against a published list and against our own adaptive search, with the miss rates reported: AgentDojo templates 10 of 20 flagged (8 before one pattern; two held-out templates still 0 of 4); adaptive search evasion 88% before fixes, 28% after on an unseen seed. The policy still stopped every page (0 breaches). | `redteam/thirdparty.py`, `redteam/adaptive.py`, `docs/RED-TEAM.md` |
| **To improve:** test the scanner against a published list of injection pages and report the miss rate | Done (above). We used AgentDojo's published injection templates (MIT); this is scanner recall only, no AgentDojo benchmark score is claimed. | `redteam/thirdparty.py` |
| **To improve:** show the live sandbox run in the README with the transaction trail | **Open.** The README describes the 6 Oct run; the order and capture IDs need a fresh local `python live_check.py` run, which needs the owner's sandbox credentials. | README, "What is verified" |
| **Lesson:** a one-command test target | `make all` (tests, red-team, leak harness): no database, keys, network or PayPal. | `Makefile` |
| **Lesson:** payment tests from a clean machine | CI runs the tests, red-team, leak harness and adaptive attack on Linux, Windows and macOS with Python 3.12 and 3.13; dependencies are pinned in `requirements.lock`. | `.github/workflows/ci.yml` |
| **Lesson:** attacks on the payment path | 50 scripted attacks + mandate attacks, an independent oracle, 14 ablations, 3,000 fuzzed sessions, a mandate fuzz, an adaptive page attack, and a self-serve attack runner. | `docs/RED-TEAM.md`, `ATTACK-ME.md` |
| **Lesson:** no tag on the filed code | The filed version is tagged (`devpost-submission`, `drawerrr-submission` on the original repo) and 2.0 is a separate repo. | see README note |
| **Lesson:** audit trails of each transfer | Hash-chained audit log existed; 2.0 adds an offline verifier with per-request receipts and checkpoint comparison. | `python -m trustgate.verify`, `tests/test_verify.py` |
| **Worked:** agent is an untrusted proposer; only policy authorizes; hosted demo | Unchanged. | README |
| **Could be better:** hosted demo simulates PayPal | Still true and stated. The sandbox run is the stronger evidence (see the open item above). | README |

## What we did not take from the review, and why

Nothing was dismissed. Two items are open: the live sandbox transaction trail (needs the owner's credentials) and durable state on the hosted free tier (needs a paid disk, or a different host).
