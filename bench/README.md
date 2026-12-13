# bench — does recursive / fan-out decomposition help?

Short answer, measured: **no.** A single strong agent matched or beat fan-out on recall, while fan-out added token cost and false-positive noise. This is the evidence behind the [method](../METHODOLOGY.md)'s "single agent, not fan-out" default.

## Run it yourself

```bash
pip install openai
export OPENROUTER_API_KEY=...
python harness.py                                   # all fixtures, single vs naive fan-out
python harness.py --task vuln-api --model anthropic/claude-sonnet-4.6
```

`harness.py` is self-contained: it audits each fixture two ways — **one strong agent over the whole repo** vs a **naive per-file fan-out** — and scores recall deterministically against the planted defects (a defect is found if a finding cites its `file:line` within tolerance, or names the file + the defect keyword).

### Fixtures (synthetic, planted defects — no third-party or production code)

| task | files | planted defects | flavor |
|---|---|---|---|
| `vuln-api` | small Flask app | 4 | SQLi, missing auth, MD5, forgeable token |
| `web-shop` | 5 modules | 8 | auth / payments / crypto / storage |
| `microservices` | ~17 files, 6 services | 16 | cross-service, repeated patterns |

## The result

### Self-contained reproduction (run `harness.py` yourself)

One run on `anthropic/claude-sonnet-4.6` over the three bundled fixtures (numbers vary run to run; temperature 0):

| task | defects | single agent | naive fan-out |
|---|---|---|---|
| `microservices` | 16 | 15 | 16 |
| `vuln-api` | 4 | 4 | 4 |
| `web-shop` | 8 | 7 | 6 |
| **total** | **28** | **26** | **26** |

Recall **ties** (26/28 each) — but the fan-out spent **~8× the LLM calls** to get there (one call per file = ~24, vs one call per repo = 3). At this scale, decomposition buys nothing it didn't already have; it just costs more. That is the whole point: *more agents ≠ more recall, only more spend.* (This harness scores recall and call count; it does not score the false-positive **noise** fan-out adds — see the headline numbers below, which do.)

### Original experiment (richer orchestrator, reported)

The headline numbers below come from the **original** experiment — a richer bounded-depth *tree* orchestrator (with adversarial verification) that is **not part of this repo**; reported here as the fuller evidence, including the noise fan-out generates:

| condition | single strong agent | recursive fan-out |
|---|---|---|
| across the configs (4–46 defects; strong & weak models; forced & unforced decomposition) | matched or beat fan-out | **never won** |
| 90-file generated codebase, **forced** fan-out, low effort (the regime *most* favorable to decomposition) | 46/46 | 44/46, **+98 noise findings, ~30× the agents** |

Fan-out's predicted advantage — splitting work that overflows one context window — never materialized, because the targets never overflowed a single strong agent's context. Decomposition is expected to help only past that threshold.

## On verifying the measurement itself

Two scoring bugs were caught *in the harness* during the work — most notably a **basename collision** (`file_0.py` repeated across services) that inflated recall to a false perfect score until scoring was switched to full repo-relative paths. Catching them is the point: the measurement deserves the same "don't trust a result you haven't verified" discipline the method applies to findings. (See the note in `harness.py`'s `_found()`.)

## Takeaway

For audit-like tasks at realistic scale, the lever is not *more agents* — it's **one strong agent + load-bearing verification**. Spend the budget on verifying what you found, not on fanning out to find more.

---

# verdict-eval — does the *verify* step keep real bugs and kill false positives?

Recall (above) measures the **find** half. But this tool is called *verified*-audit — the half it lives or dies on is **verify**, and recall says nothing about it. `verdict_eval.py` measures that half: it runs the tool's real `verify_one` path over a frozen gold set (`verdict_gold.jsonl`) whose keep/refute answer is known, and scores agreement.

```bash
export OPENROUTER_API_KEY=...
python verdict_eval.py                       # 38 gold findings, verify each
```

The gold set has two classes: **keep** (a real planted defect the verifier should confirm) and **refute** (a fabricated finding citing real, *clean* code — a parameterized query mislabeled SQLi, a constant mislabeled a secret — the verifier should kill). A keep that gets refuted is a **false negative**, the dangerous direction for a security tool; a refute that gets confirmed is noise the verify missed. Keeps are tiered `core` (clear-cut, untrusted-input-to-sink) vs `debatable` (real but off-axis — float-money, static IV, TOCTOU); only `core` is the headline.

## The result, and what it exposes (two identical runs, `claude-sonnet-4.6`)

| axis | result |
|---|---|
| refute-agreement (false positives killed) | **10/10 (100%)** |
| **core keep-agreement (real bugs kept)** | **5/23 (21%)** |
| debatable keep | 0/5 |
| inconclusive | 0 |

Measured 2026-12-13 at `c39f8fd`, with the model called through the Anthropic API directly instead of OpenRouter (same `verify_one`, same scoring). The release before it (`3394bb0`) scored 4/23 in the same setup — the same four survivors as the 2026-07-07 OpenRouter run.

The verify step kills false positives cleanly but **refutes 18 of 23 real defects** on these fixtures. This is not a harness artifact (0 inconclusive; every verdict is coherent and reasoned) — it is [METHODOLOGY §3's **"source, not just sink"**](../METHODOLOGY.md#3-verify--the-load-bearing-step) principle biting, quantified. The five survivors are exactly the findings that need no source-trace:

- `app.py:12` (SQLi) and `app.py:24` (missing auth) — the Flask route carrying the untrusted input sits *inside* the verifier's ±30-line window, so reachability is visible.
- `auth.py:8` (unsalted SHA-1 password hash) — its caller `login()`, which takes the password, sits in the same window. A borderline keep: it was refuted until `c39f8fd` moved the claim inside the untrusted-input markers, the only one of the 38 verdicts that change moved.
- `crypto_utils.py:3` and `shared/db.py:3` (hardcoded secrets) — a committed secret is a secret regardless of input flow; no reachability needed.

Every refuted keep is **sink-only**: the taint *source* (the HTTP entry point) lives in another file or isn't wired up in the fixture at all, and on Python there is no deterministic reachability aid (`deadcode` is Go-only). Faced with a real sink it can't prove is reachable, the verifier applies its documented *"when in doubt, real=false"* rule and refutes. By its own rules it is correct; the cost is that on thin-reachability inputs it drops most sink-only findings.

**That gap is the finding.** The two halves of the tool use different bars for "real": recall counts a defect as found the moment it's cited; verify demands a demonstrable source→sink path and drops it otherwise. Recall's 26/28 completely hides this — which is the whole reason the verify axis needs its own frozen benchmark. Treat `core keep-agreement` the way the [SLI section](../METHODOLOGY.md#the-failure-moves-up-a-level-watch-the-rate) treats inconclusive rate: a drop across releases means the verify step's refute-bias is starving recall, the direction this method most wants to catch.

Numbers vary run to run (temperature 0, but the provider isn't deterministic); `verdict_eval.py` appends each run to `verdict_history.jsonl` and exits non-zero only on a **false negative** — a killed real bug — matching the tool's own red line.
