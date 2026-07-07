#!/usr/bin/env python3
"""verdict-eval: does the *verify* step keep real bugs and kill false positives?

bench/harness.py measures the FIND half (recall of planted defects). This measures the VERIFY
half — the half a tool called *verified*-audit lives or dies on. It runs the tool's real
`verify_one` verdict path over a frozen gold set of findings whose keep/refute answer is known,
and scores agreement. Run it per-release or when you change the verify prompt / model.

  pip install openai
  export OPENROUTER_API_KEY=...
  python verdict_eval.py                                  # full gold set
  python verdict_eval.py --model anthropic/claude-sonnet-4.6

Gold set (verdict_gold.jsonl), two classes:
  keep   — a real planted defect; the verifier SHOULD confirm real=true.
           A keep that gets refuted is a FALSE NEGATIVE — the tool killed a real bug. Red line.
  refute — a fabricated finding that cites real, clean code (parameterized query mislabeled SQLi,
           a constant mislabeled a secret, ...); the verifier SHOULD say real=false.
           A refute that gets confirmed is noise surfaced.

Keeps are tiered. `core` = clear-cut, untrusted-input-to-sink defects → the headline keep number.
`debatable` = real but off-axis for a source-sink verifier (float-money, static IV, TOCTOU, ...);
reported separately, NOT in the headline, because an honest verifier may legitimately downgrade them.

An empty/unparsed verdict is INCONCLUSIVE (verify hiccup), never silently counted as a refute —
same rule bucket_verdicts enforces in the tool.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_HERE, "..", "tool"))
import verified_audit as va  # noqa: E402

GOLD = os.path.join(_HERE, "verdict_gold.jsonl")
HISTORY = os.path.join(_HERE, "verdict_history.jsonl")
TASKS = os.path.join(_HERE, "tasks")


def load_gold() -> list[dict]:
    with open(GOLD) as f:
        return [json.loads(l) for l in f if l.strip()]


def judge(cli, model: str, g: dict) -> dict:
    repo = os.path.join(TASKS, g["repo"], "repo")
    finding = {"file": g["file"], "line": g["line"], "type": g["type"], "attack": g["attack"]}
    # python fixtures → no deterministic Go reachability; use the honest NOREACH path the tool
    # itself uses on non-Go repos.
    out = va.verify_one(cli, repo, finding, model, lang="python", reach_verified=False)
    real = (out.get("verdict") or {}).get("real")
    if not isinstance(real, bool):
        got = "inconclusive"
    else:
        got = "keep" if real else "refute"
    return {**g, "got": got, "reason": (out.get("verdict") or {}).get("reason", "")}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="anthropic/claude-sonnet-4.6")
    ap.add_argument("--workers", type=int, default=6)
    args = ap.parse_args()

    gold = load_gold()
    cli = va.make_client()
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        results = list(ex.map(lambda g: judge(cli, args.model, g), gold))

    def bucket(want_gold, tier=None):
        return [r for r in results if r["gold"] == want_gold and (tier is None or r["tier"] == tier)]

    core_keep = bucket("keep", "core")
    deb_keep = bucket("keep", "debatable")
    refute = bucket("refute")

    def agree(items, want):
        ok = [r for r in items if r["got"] == want]
        inc = [r for r in items if r["got"] == "inconclusive"]
        return ok, inc

    ck_ok, ck_inc = agree(core_keep, "keep")
    dk_ok, dk_inc = agree(deb_keep, "keep")
    rf_ok, rf_inc = agree(refute, "refute")

    def pct(n, d):
        return f"{n}/{d}" + (f" ({100*n//d}%)" if d else "")

    print(f"\nverdict-eval — model={args.model}  gold={len(gold)}\n")
    print(f"  core keep-agreement   {pct(len(ck_ok), len(core_keep))}   "
          f"(real bugs kept; misses = FALSE NEGATIVES)")
    print(f"  refute-agreement      {pct(len(rf_ok), len(refute))}   "
          f"(false positives killed)")
    print(f"  debatable keep        {pct(len(dk_ok), len(deb_keep))}   "
          f"(off-axis; not headline)")
    inc_total = len(ck_inc) + len(dk_inc) + len(rf_inc)
    print(f"  inconclusive          {inc_total}   (verify hiccups; surfaced, not cleared)\n")

    # the two failure modes that matter — name names
    fn = [r for r in core_keep if r["got"] == "refute"]
    fp = [r for r in refute if r["got"] == "keep"]
    if fn:
        print("  FALSE NEGATIVES (real bug refuted — investigate):")
        for r in fn:
            print(f"    - {r['repo']}/{r['file']}:{r['line']} [{r['type']}] :: {r['reason'][:100]}")
    if fp:
        print("  false positives surfaced (noise the verify missed):")
        for r in fp:
            print(f"    - {r['repo']}/{r['file']}:{r['line']} [{r['type']}] :: {r['reason'][:100]}")
    if not fn and not fp:
        print("  no false negatives, no surfaced false positives.")

    row = {
        "ts": int(time.time()), "model": args.model, "gold": len(gold),
        "core_keep": [len(ck_ok), len(core_keep)], "refute": [len(rf_ok), len(refute)],
        "debatable_keep": [len(dk_ok), len(deb_keep)], "inconclusive": inc_total,
        "false_negatives": [f"{r['repo']}/{r['file']}:{r['line']}" for r in fn],
        "false_positives": [f"{r['repo']}/{r['file']}:{r['line']}" for r in fp],
    }
    with open(HISTORY, "a") as f:
        f.write(json.dumps(row) + "\n")
    print(f"\n  appended → {os.path.relpath(HISTORY, _HERE)}")

    # exit non-zero ONLY on a false negative (the red line) — matches the tool's own bias:
    # a killed real bug is the failure this project exists to prevent. Surfaced FPs / inconclusive
    # are safe-side and do not fail the run.
    return 1 if fn else 0


if __name__ == "__main__":
    raise SystemExit(main())
