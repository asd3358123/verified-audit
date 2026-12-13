# tool — headless Go verified-audit

`verified_audit.py` runs the [method](../METHODOLOGY.md) against a Go repo: **deadcode** computes reachability deterministically, the LLM judges semantics only on reachable code, every finding is adversarially verified, and failures are surfaced (never silently treated as clean).

## Dependencies (all pinned)

```bash
pip install openai==2.44.0
go install golang.org/x/tools/cmd/deadcode@v0.47.0   # needs Go >= 1.25
export OPENROUTER_API_KEY=...    # OpenAI-compatible endpoint; Claude via OpenRouter by default
```

## Run locally

```bash
# full scan of specific high-risk dirs
python verified_audit.py --repo /path/to/repo --paths ./internal/handler ./pkg/auth --out report.md

# only what changed since a base commit (diff mode)
python verified_audit.py --repo /path/to/repo --diff <base_sha> --out report.md

# TRIAGE mode — verify/refute an existing scanner's findings (kills false positives)
gosec -no-fail -fmt sarif -out gosec.sarif ./...
python verified_audit.py --repo /path/to/repo --sarif gosec.sarif --out triage.md
```

### Two modes

- **Audit** (`--paths` / `--diff`): a strong agent raises findings, then they're verified.
- **Triage** (`--sarif`): findings come from a scanner you already run (gosec / semgrep / CodeQL); the LLM + deadcode verify or refute each one. Same verification pipeline, so dead-code findings are auto-refuted and verify failures surface as *inconclusive* — never silently cleared. This is usually the cheapest high-value use: most teams drown in SAST false positives, and this kills them with reasons attached. See [`workflows/triage-sast.yml`](workflows/triage-sast.yml), and a worked example on the open-source ffuf (25 gosec alerts → 9 kept, 16 false positives refuted): [`../examples/triage-demo.md`](../examples/triage-demo.md).

### Languages (`--lang`)

Audit, verify, and triage work on **`go` / `python` / `javascript` / `typescript`** (and triage over `--sarif` works on any language your scanner — semgrep, CodeQL — emits SARIF for).

The **deterministic dead-code reachability is Go-only on purpose.** Go's `deadcode` gives a *sound* whole-program call graph; for dynamic languages, an unsound dead-code heuristic would risk *false negatives* — auto-refuting a finding that's actually reachable, which is the dangerous failure mode for a security gate. So for non-Go, there's no dead-code auto-refute; every finding goes through the adversarial verify. You still get the verification and fail-loud guarantees, just not the free reachability filter.

```bash
python verified_audit.py --repo /path/to/python/repo --paths ./app --lang python --out report.md
python verified_audit.py --repo /path/to/repo --sarif semgrep.sarif --lang typescript --out triage.md
```

| flag | default | meaning |
|---|---|---|
| `--repo` | `.` | repo root |
| `--paths` | — | dirs/files to audit (skips `_test.go` and `*.pb.go`) |
| `--diff <sha>` | — | audit only `.go` files changed since `<sha>` |
| `--sarif <file>` | — | **triage mode**: verify/refute a scanner's SARIF (gosec/semgrep/CodeQL) instead of auditing from scratch |
| `--lang` | `go` | `go` / `python` / `javascript` / `typescript`. Go gets deterministic dead-code reachability; the others rely on the verify pass |
| `--audit-model` | `anthropic/claude-sonnet-4.6` | model for the audit pass |
| `--verify-model` | `anthropic/claude-sonnet-4.6` | model for the adversarial verify (tier matters less than the harness) |
| `--concurrency` | `6` | parallel verify calls |
| `--fail-on` | `never` | `confirmed` → exit 1 on a confirmed finding **or an incomplete scan** |
| `--out` | `audit-report.md` | report path |
| `--json-summary` | — | also write machine-readable run counts + rates (JSON) here, for scraping into a metrics backend — see below |

The report has **Confirmed / Inconclusive / Refuted** sections; if an audit batch failed to parse, or an in-scope file was skipped (over 2 MB, or unreadable — listed under **Not read**), it carries a `⚠️ SCAN INCOMPLETE` banner. `[info] auto-refuted N` on stderr tells you the dead-code refute actually fired.

## Wire into CI (pre-ship gate)

1. Copy `verified_audit.py` into your repo (e.g. `ci/verified_audit.py`).
2. Copy `workflows/sast.yml` and `workflows/verified-audit.yml` into `.gitea/workflows/` (or `.github/workflows/`).
3. Set secret `OPENROUTER_API_KEY` (and a private-module token if your repo has private deps).
4. Edit the `<--` spots: ship `branches`, `runs-on`, high-risk dirs, GOPRIVATE.
5. ⚠️ **The workflow must exist on the branch you push.** Actions reads the workflow from the pushed ref — putting it on `main` does not gate pushes to a long-lived `release` branch unless `release` also has the file.

Start `--fail-on never` (advisory: report only). Flip to `--fail-on confirmed` once you trust it.

## Monitor the inconclusive rate (unattended runs)

Fail-loud is a *per-run* property: a failed verify surfaces as **inconclusive**, a failed audit batch or a skipped in-scope file flips the **⚠️ SCAN INCOMPLETE** banner, and under `--fail-on confirmed` any of these fails the gate. But once this runs unattended — scheduled, across a fleet, or in the advisory phase — a single red run is visible while a *slow creep* in the inconclusive rate is not. That rate is a second-order SLI: when it climbs, your verify provider is degrading or path resolution is silently breaking, i.e. false-negative risk is rising — the exact thing this tool exists to prevent.

`--json-summary` makes the numbers scrapeable (the tool keeps no history itself — your metrics stack does):

```bash
python verified_audit.py --repo . --diff <base_sha> --out report.md --json-summary summary.json
cat summary.json
# { "raised": 12, "confirmed": 3, "refuted": 7, "inconclusive": 2,
#   "audit_failed": 0, "audit_total": 1, "files_unread": 0, "incomplete": true,
#   "inconclusive_rate": 0.1667, "audit_fail_rate": 0.0 }
```

A summary is written on **every** run (including clean / no-files runs, as all-zeros) so the time series has no gaps. Push it wherever you already alert — Prometheus pushgateway, CloudWatch, a BigQuery row — and alert when `inconclusive_rate` / `audit_fail_rate` drifts above baseline. Aggregate the raw counts across runs; don't average the per-run rates (the denominators differ).

## Cost

A full scan of a few thousand lines of high-risk code is roughly **~$1** (deadcode is free; one audit pass + per-finding verify). Diff mode on a PR is cents. The verify model tier barely affects quality once deadcode supplies reachability — a cheaper model is usually fine.

## Adapting beyond this setup

- **Not OpenRouter?** It's the OpenAI Python SDK pointed at `base_url`; swap `make_client()` for any OpenAI-compatible endpoint.
- **Not Gitea?** The workflows are plain Actions YAML; the artifact→summary workaround is only needed where `upload-artifact@v4` is unsupported.
- **Not Go?** The reachability layer is Go-specific (deadcode). The method ([METHODOLOGY.md](../METHODOLOGY.md)) is language-agnostic; you'd substitute a reachability source for your language (or run reachable-by-default and lean harder on the adversarial verify).
