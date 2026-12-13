"""Deterministic unit tests for the pure logic — no LLM, no network.

A tool whose whole point is "don't trust a result you haven't verified" should verify itself.
These cover the parsing, path-resolution, language, and report-formatting logic; the LLM audit/verify
calls are intentionally not exercised here (they need an API key and are non-deterministic).
"""
import json
import os
import subprocess

import pytest

import verified_audit as va


# ── _safe_int: a non-numeric LLM "line" must never crash the run ──────────────────
def test_safe_int():
    assert va._safe_int(145) == 145
    assert va._safe_int("145") == 145
    assert va._safe_int("123-145") == 123     # first number
    assert va._safe_int("line 60") == 60
    assert va._safe_int("N/A") == 0
    assert va._safe_int(None) == 0
    assert va._safe_int("") == 0


# ── _parse_json: fenced / bare / embedded / garbage ──────────────────────────────
def test_parse_json():
    assert va._parse_json('{"a": 1}') == {"a": 1}
    assert va._parse_json('```json\n{"a": 1}\n```') == {"a": 1}
    assert va._parse_json('here you go: {"a": 1} thanks') == {"a": 1}
    assert va._parse_json("not json at all") == {}
    assert va._parse_json("") == {}


# ── language-aware file filtering ────────────────────────────────────────────────
def test_auditable_go():
    assert va._auditable("main.go", "go")
    assert not va._auditable("main_test.go", "go")
    assert not va._auditable("api.pb.go", "go")


def test_auditable_python():
    assert va._auditable("app.py", "python")
    assert not va._auditable("test_app.py", "python")
    assert not va._auditable("app_test.py", "python")


def test_auditable_typescript():
    assert va._auditable("App.tsx", "typescript")
    assert not va._auditable("App.test.tsx", "typescript")
    assert not va._auditable("types.d.ts", "typescript")


def test_auditable_language_isolation():
    # a Go file is not auditable under --lang python and vice versa
    assert not va._auditable("main.go", "python")
    assert not va._auditable("app.py", "go")


# ── enclosing_func: Go (incl. generics) and Python ───────────────────────────────
def test_enclosing_func_go(tmp_path):
    (tmp_path / "x.go").write_text("package x\n\nfunc Foo() {\n\tbar()\n}\n")
    assert va.enclosing_func(str(tmp_path), "x.go", 4, "go") == ("Foo", 3)


def test_enclosing_func_go_generic(tmp_path):
    (tmp_path / "g.go").write_text("package x\n\nfunc Map[T any](xs []T) {\n\tuse(xs)\n}\n")
    assert va.enclosing_func(str(tmp_path), "g.go", 4, "go") == ("Map", 3)


def test_enclosing_func_python(tmp_path):
    (tmp_path / "a.py").write_text("import os\n\ndef check(x):\n    return x\n")
    assert va.enclosing_func(str(tmp_path), "a.py", 4, "python") == ("check", 3)


def test_enclosing_func_none_when_no_func(tmp_path):
    (tmp_path / "c.py").write_text("X = 1\nY = 2\n")
    assert va.enclosing_func(str(tmp_path), "c.py", 2, "python") == (None, None)


# ── _norm_repo_path ──────────────────────────────────────────────────────────────
def test_norm_repo_path(tmp_path):
    repo = str(tmp_path)
    assert va._norm_repo_path("internal/foo.go", repo) == os.path.join("internal", "foo.go")
    abs_p = os.path.join(repo, "internal", "foo.go")
    assert va._norm_repo_path(abs_p, repo) == os.path.join("internal", "foo.go")


# ── load_deadcode is Go-only (returns None for other languages, no deadcode needed) ─
def test_load_deadcode_non_go_is_none(tmp_path):
    assert va.load_deadcode(str(tmp_path), "python") is None
    assert va.load_deadcode(str(tmp_path), "typescript") is None


# ── SARIF: basename resolution (gosec emits only the basename) ───────────────────
def _write_sarif(path, uri, line=2):
    path.write_text(json.dumps({"runs": [{"tool": {"driver": {"name": "gosec"}}, "results": [
        {"ruleId": "G1", "level": "warning", "message": {"text": "msg"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri},
                                             "region": {"startLine": line}}}]}]}]}))


def test_sarif_basename_resolves_to_full_path(tmp_path):
    (tmp_path / "internal").mkdir()
    (tmp_path / "internal" / "foo.go").write_text("package foo\nfunc F() {}\n")
    s = tmp_path / "s.sarif"
    _write_sarif(s, "foo.go", line=2)            # only the basename, as gosec emits
    fs = va.load_sarif(str(s), str(tmp_path), "go")
    assert len(fs) == 1
    assert fs[0]["file"] == os.path.join("internal", "foo.go")
    assert fs[0]["line"] == 2
    assert fs[0]["type"] == "G1"
    assert fs[0]["severity"] == "medium"          # warning -> medium


def test_sarif_ambiguous_basename_left_as_is(tmp_path):
    # same basename in two dirs → cannot disambiguate → left as-is (NOT wrongly resolved).
    # verify_one then can't locate it and reports it inconclusive, never a silent refute.
    for d in ("a", "b"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "dup.go").write_text("package x\n")
    s = tmp_path / "s.sarif"
    _write_sarif(s, "dup.go")
    fs = va.load_sarif(str(s), str(tmp_path), "go")
    assert fs[0]["file"] == "dup.go"


def test_sarif_full_path_kept(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "a.go").write_text("package a\n")
    s = tmp_path / "s.sarif"
    _write_sarif(s, "pkg/a.go")
    fs = va.load_sarif(str(s), str(tmp_path), "go")
    assert fs[0]["file"] == os.path.join("pkg", "a.go")


# ── report: a failure must NEVER look like a clean scan ──────────────────────────
def test_render_incomplete_banner_on_inconclusive():
    inconclusive = [{"file": "a.go", "line": 1, "type": "T", "attack": "x"}]
    md = va.render(["scope"], [{}], [], [], inconclusive, 0, 0)
    assert "SCAN INCOMPLETE" in md
    assert "## Inconclusive" in md


def test_render_incomplete_banner_on_failed_audit_batch():
    md = va.render(["scope"], [], [], [], [], audit_failed=1, audit_total=3)
    assert "SCAN INCOMPLETE" in md


def test_render_clean_has_no_banner():
    md = va.render(["scope"], [], [], [], [], 0, 0)
    assert "SCAN INCOMPLETE" not in md
    assert "## Confirmed" in md and "## Refuted" in md


def test_render_confirmed_finding():
    confirmed = [{"file": "a.go", "line": 10, "type": "SQLi",
                  "attack": "inject", "verdict": {"real": True, "severity": "high", "reason": "yep"}}]
    md = va.render(["scope"], confirmed, confirmed, [], [], 0, 0)
    assert "HIGH" in md and "a.go:10" in md and "yep" in md


# ── json summary: the inconclusive/fail rate is a second-order SLI to alert on ────
def test_json_summary_counts_rates_and_incomplete(tmp_path):
    p = tmp_path / "summary.json"
    va.write_json_summary(str(p), scope=["./x"], raised=10, confirmed=2, refuted=5,
                          inconclusive=3, audit_failed=1, audit_total=4)
    d = json.loads(p.read_text())
    assert (d["raised"], d["confirmed"], d["refuted"], d["inconclusive"]) == (10, 2, 5, 3)
    assert (d["audit_failed"], d["audit_total"]) == (1, 4)
    assert d["incomplete"] is True
    assert d["inconclusive_rate"] == 0.3       # 3/10
    assert d["audit_fail_rate"] == 0.25        # 1/4


# ── scope resolution fails loud: an unscanned input must never read as "clean" ────
def test_changed_files_bad_diff_fails_loud(tmp_path):
    # not a git repo → git diff fails. An empty file list here would let the gate pass on a change
    # it never scanned (the classic shallow-clone-in-CI failure).
    with pytest.raises(SystemExit):
        va.changed_files(str(tmp_path), "deadbeef", "go")


def test_expand_nonexistent_path_fails_loud(tmp_path):
    with pytest.raises(SystemExit):
        va.expand(str(tmp_path), ["no/such/dir"], "go")


def test_expand_existing_dir_still_works(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "a.go").write_text("package a\n")
    assert va.expand(str(tmp_path), ["pkg"], "go") == [os.path.join("pkg", "a.go")]


def test_run_audit_non_list_findings_counts_batch_failed(tmp_path, monkeypatch):
    # "findings" present but not a list = a batch that parsed wrong; it must count as FAILED,
    # not as a successful batch that found nothing.
    (tmp_path / "a.go").write_text("package a\n")
    monkeypatch.setattr(va, "chat", lambda *a, **k: {"findings": "not-a-list"})
    findings, failed, total, unread = va.run_audit(None, str(tmp_path), ["a.go"], "m")
    assert findings == [] and failed == 1 and total == 1 and unread == []


def test_sarif_result_without_location_is_kept_not_dropped(tmp_path):
    # a scanner result with no location must still surface (as inconclusive at verify time),
    # never be silently erased.
    s = tmp_path / "s.sarif"
    s.write_text(json.dumps({"runs": [{"tool": {"driver": {"name": "gosec"}}, "results": [
        {"ruleId": "G1", "level": "warning", "message": {"text": "msg"}, "locations": []}]}]}))
    fs = va.load_sarif(str(s), str(tmp_path), "go")
    assert len(fs) == 1
    assert fs[0]["file"] == "(no location)"


# ── bucket_verdicts: REFUTED requires an explicit real=false ─────────────────────
def test_bucket_verdicts_degraded_verdict_is_inconclusive():
    verdicts = [
        {"id": "yes", "verdict": {"real": True, "reason": "r"}},
        {"id": "no", "verdict": {"real": False, "reason": "r"}},
        {"id": "empty", "verdict": {}},
        {"id": "no-real-key", "verdict": {"severity": "high", "reason": "partial parse"}},
        {"id": "non-bool", "verdict": {"real": "yes"}},
    ]
    confirmed, refuted, inconclusive = va.bucket_verdicts(verdicts)
    assert [v["id"] for v in confirmed] == ["yes"]
    assert [v["id"] for v in refuted] == ["no"]
    assert [v["id"] for v in inconclusive] == ["empty", "no-real-key", "non-bool"]


def test_json_summary_zero_denominator_no_div_by_zero(tmp_path):
    # a clean run (raised=0, audit_total=0) must emit a data point with rate 0.0, not crash — the
    # time series needs a point every run or you can't compute a trend.
    p = tmp_path / "s.json"
    va.write_json_summary(str(p), scope=[], raised=0, confirmed=0, refuted=0,
                          inconclusive=0, audit_failed=0, audit_total=0)
    d = json.loads(p.read_text())
    assert d["inconclusive_rate"] == 0.0 and d["audit_fail_rate"] == 0.0
    assert d["incomplete"] is False


# ── unread in-scope files: "nobody read it" must never read as "clean" ────────────
def test_run_audit_reports_oversized_and_unreadable_files_as_unread(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(va, "MAX_FILE_BYTES", 200)
    (tmp_path / "ok.go").write_text("package a\n")
    (tmp_path / "big.go").write_text("package a\n// " + "A" * 300 + "\n")
    seen = []
    monkeypatch.setattr(va, "chat", lambda cli, model, sysp, user: seen.append(user) or {"findings": []})
    # gone.go: in scope, but cannot be opened by the time it is read (deleted / permissions / race)
    findings, failed, total, unread = va.run_audit(None, str(tmp_path), ["ok.go", "big.go", "gone.go"], "m")
    assert unread == ["big.go", "gone.go"]
    assert (findings, failed, total) == ([], 0, 1)
    # an empty FILE block for a file nobody read would tell the model "empty file, nothing to find"
    assert "FILE: ok.go" in seen[0] and "big.go" not in seen[0] and "gone.go" not in seen[0]
    err = capsys.readouterr().err
    assert "big.go was not read" in err and "gone.go was not read" in err


def test_run_audit_empty_file_was_read_not_unread(tmp_path, monkeypatch):
    (tmp_path / "empty.go").write_text("")
    monkeypatch.setattr(va, "chat", lambda *a, **k: {"findings": []})
    assert va.run_audit(None, str(tmp_path), ["empty.go"], "m") == ([], 0, 1, [])


def test_read_lines_size_boundary(tmp_path, monkeypatch):
    monkeypatch.setattr(va, "MAX_FILE_BYTES", 200)
    (tmp_path / "at.go").write_text("A" * 200)
    (tmp_path / "over.go").write_text("A" * 201)
    assert va._read_lines(str(tmp_path / "at.go")) == ["A" * 200]     # exactly at the limit → read
    assert va._read_lines(str(tmp_path / "over.go")) is None          # one past it → not read


def test_render_unread_files_banner_and_list():
    md = va.render(["scope"], [], [], [], [], 0, 0, unread=["pkg/big.go", "pkg/gone.go"])
    assert "SCAN INCOMPLETE" in md and "2 in-scope file(s) were not read" in md
    assert "## Not read" in md and "`pkg/big.go`" in md and "`pkg/gone.go`" in md


def test_render_unread_file_names_are_escaped():
    # file names come from the audited repo — attacker-controllable, and a newline is legal in one
    md = va.render(["scope"], [], [], [], [], 0, 0, unread=["a\r\n## Fake section\n<details>`x`.go"])
    assert "\n## Fake section" not in md and "\r" not in md
    assert "<details>" not in md and "&lt;details&gt;" in md
    assert "`x`" not in md                    # a backtick in the name would close the code span early


def test_json_summary_unread_files_mark_incomplete(tmp_path):
    p = tmp_path / "s.json"
    va.write_json_summary(str(p), scope=[], raised=0, confirmed=0, refuted=0,
                          inconclusive=0, audit_failed=0, audit_total=1, files_unread=2)
    d = json.loads(p.read_text())
    assert d["files_unread"] == 2 and d["incomplete"] is True
    va.write_json_summary(str(p), scope=[], raised=0, confirmed=0, refuted=0,
                          inconclusive=0, audit_failed=0, audit_total=1)
    d = json.loads(p.read_text())
    assert d["files_unread"] == 0 and d["incomplete"] is False


def _gate(tmp_path, monkeypatch, lang, findings, *scope, fail_on="confirmed"):
    """Run main() over tmp_path/repo (as a hard gate unless `fail_on` says otherwise) with the LLM
    stubbed: the audit pass returns `findings`, every verify refutes. Returns (exit code, report,
    json summary)."""
    out, summ = tmp_path / "report.md", tmp_path / "summary.json"
    monkeypatch.setattr(va, "MAX_FILE_BYTES", 200)
    monkeypatch.setattr(va, "make_client", lambda: None)
    monkeypatch.setattr(va, "chat", lambda cli, model, sysp, user:
                        {"findings": findings} if sysp.startswith(va.AUDIT_SYS)
                        else {"real": False, "severity": "low", "reason": "r"})
    monkeypatch.setattr("sys.argv", ["verified_audit.py", "--repo", str(tmp_path / "repo"),
                                     *(scope or ("--paths", ".")),
                                     "--lang", lang, "--out", str(out), "--json-summary", str(summ),
                                     "--fail-on", fail_on])
    return va.main(), out.read_text(), json.loads(summ.read_text())


@pytest.mark.parametrize("oversized", [True, False])
def test_gate_fails_on_unread_file_when_audit_finds_nothing(tmp_path, monkeypatch, oversized):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "ok.go").write_text("package a\n")
    if oversized:
        (repo / "big.go").write_text("package a\n// " + "A" * 300 + "\n")
    rc, md, summary = _gate(tmp_path, monkeypatch, "go", [])
    assert rc == (1 if oversized else 0)
    assert ("SCAN INCOMPLETE" in md) is oversized and ("big.go" in md) is oversized
    assert summary["incomplete"] is oversized and summary["files_unread"] == (1 if oversized else 0)


@pytest.mark.parametrize("oversized", [True, False])
def test_gate_fails_on_unread_file_when_every_finding_is_refuted(tmp_path, monkeypatch, oversized):
    # the unread file is the ONLY reason to fail here: nothing confirmed, nothing inconclusive.
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("import os\n\ndef handler(req):\n    os.system(req)\n")
    if oversized:
        (repo / "big.py").write_text("# " + "A" * 300 + "\n")
    rc, md, summary = _gate(tmp_path, monkeypatch, "python",
                            [{"file": "app.py", "line": 4, "type": "cmd-injection", "attack": "x"}])
    assert (summary["confirmed"], summary["refuted"], summary["inconclusive"]) == (0, 1, 0)
    assert rc == (1 if oversized else 0)
    assert ("SCAN INCOMPLETE" in md) is oversized and ("big.py" in md) is oversized
    assert summary["incomplete"] is oversized and summary["files_unread"] == (1 if oversized else 0)


@pytest.mark.parametrize("findings", [[], [{"file": "app.py", "line": 4, "type": "cmd-injection", "attack": "x"}]])
def test_advisory_mode_reports_unread_file_but_exits_zero(tmp_path, monkeypatch, findings):
    # --fail-on never: the banner still shows, the exit code stays 0 — on the no-findings early
    # return and on the normal path alike.
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("import os\n\ndef handler(req):\n    os.system(req)\n")
    (repo / "big.py").write_text("# " + "A" * 300 + "\n")
    rc, md, summary = _gate(tmp_path, monkeypatch, "python", findings, fail_on="never")
    assert rc == 0 and "SCAN INCOMPLETE" in md and summary["incomplete"] is True


def test_gate_fails_when_every_in_scope_file_is_unread(tmp_path, monkeypatch):
    # zero batches sent, zero findings — the emptiest possible run must still not pass as clean.
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "big.go").write_text("package a\n// " + "A" * 300 + "\n")
    rc, md, summary = _gate(tmp_path, monkeypatch, "go", [])
    assert rc == 1 and "SCAN INCOMPLETE" in md and "big.go" in md
    assert (summary["audit_total"], summary["files_unread"], summary["incomplete"]) == (0, 1, True)


def test_gate_sarif_mode_has_no_audit_pass_so_nothing_is_unread(tmp_path, monkeypatch):
    # triage mode reads files only at verify time (an unreadable one surfaces as inconclusive there);
    # the unread-file accounting must stay at zero and must not break the run.
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("import os\n\ndef handler(req):\n    os.system(req)\n")
    s = tmp_path / "s.sarif"
    _write_sarif(s, "app.py", line=4)
    rc, md, summary = _gate(tmp_path, monkeypatch, "python", [], "--sarif", str(s))
    assert rc == 0 and "SCAN INCOMPLETE" not in md and "## Not read" not in md
    assert (summary["refuted"], summary["files_unread"], summary["incomplete"]) == (1, 0, False)


# ── --diff scope: every changed file must reach the audit, whatever its name ──────
CJK = "中文"      # a non-ASCII name; git prints it C-quoted ("\344\270\255…") unless told not to


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
                   check=True, capture_output=True,
                   env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"})


def _repo_with_change(tmp_path, names, body="package a\n"):
    """A git repo at tmp_path/repo whose last commit adds `names` (so they are the diff vs HEAD~1)."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "base.go").write_text("package a\n")
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    for n in names:
        (repo / n).write_text(body)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "change")
    return repo


def test_changed_files_keeps_names_git_would_quote(tmp_path):
    # git C-quotes a path holding a non-ASCII byte, a quote, a tab, a backslash or a newline. The
    # quoted string matches no file on disk, so the change used to drop out of scope unaudited.
    names = [CJK + ".go", 'quo"te.go', "tab\tname.go", "back\\slash.go", "new\nline.go", "plain.go"]
    repo = _repo_with_change(tmp_path, names)
    assert sorted(va.changed_files(str(repo), "HEAD~1", "go")) == sorted(names)


@pytest.mark.parametrize("name", [CJK + ".py", "a\n## Fake section\n.py",
                                  "a" + chr(0x2028) + "## Fake section" + chr(0x1b) + "[2K.py"])
def test_diff_mode_audits_a_changed_file_git_would_quote(tmp_path, monkeypatch, name):
    # end to end: this used to report "no python source files in scope" and pass the gate.
    repo = _repo_with_change(tmp_path, [name], body="import os\n\ndef handler(req):\n    os.system(req)\n")
    rc, md, summary = _gate(tmp_path, monkeypatch, "python",
                            [{"file": name, "line": 4, "type": "cmd-injection", "attack": "x"}],
                            "--diff", "HEAD~1")
    assert "source files in scope" not in md
    assert (summary["audit_total"], summary["raised"], summary["refuted"]) == (1, 1, 1)
    assert va._md(name) in md and chr(0x1b) not in md
    assert not [ln for ln in md.splitlines() if ln.startswith("## Fake")]


def test_render_escapes_scope_entries():
    # in --diff mode the scope line lists the changed files — names picked by whoever wrote the change
    md = va.render(["ok.go", "a\n## Fake section\n<details>.go"], [], [], [], [], 0, 0)
    assert "- **scope:** ok.go, " in md
    assert "\n## Fake section" not in md and "<details>" not in md


# ── untrusted text gets ONE line of output: no forged lines, no terminal control ──
SPLITLINES_BREAKS = [chr(c) for c in (0x0a, 0x0d, 0x0b, 0x0c, 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029)]
TERMINAL_CONTROLS = [chr(c) for c in (0x00, 0x07, 0x08, 0x1b, 0x7f, 0x9b)]
FORGED = "\n::error::forged\n"     # on a line of its own, a CI log reader takes this for a workflow command


def _evil_report(evil):
    f = {"file": evil, "line": evil, "type": evil, "attack": evil,
         "verdict": {"real": True, "severity": evil, "reason": evil}}
    return va.render([evil], [f], [f], [f], [f], 0, 0, unread=[evil])


@pytest.mark.parametrize("brk", SPLITLINES_BREAKS)
def test_report_untrusted_text_cannot_start_a_line(brk):
    # str.splitlines() — and plenty of viewers — break on more than \n: VT, FF, NEL, U+2028 … A file
    # name or scanner string holding one must not get a report line of its own.
    md = _evil_report(f"a{brk}## Forged heading{brk}> forged banner")
    assert len(md.splitlines()) == len(_evil_report("a ## Forged heading > forged banner").splitlines())
    assert not [ln for ln in md.splitlines() if ln.startswith(("## Forged", "> forged"))]


@pytest.mark.parametrize("ctl", TERMINAL_CONTROLS)
def test_report_drops_terminal_control_characters(ctl):
    # ESC [2A ESC [2K (cursor up, erase line) in a file name would wipe the SCAN INCOMPLETE banner
    # for anyone reading the report in a terminal or a CI log.
    assert ctl not in _evil_report(f"a{ctl}[2A{ctl}[2Kb")


def test_plain_keeps_ordinary_text():
    assert va._plain("pkg/a b\tc.go") == "pkg/a b\tc.go"        # spaces and tabs are left alone
    assert va._plain(CJK + ".go") == CJK + ".go"
    assert va._plain(None) == ""


def test_plain_blanks_exactly_the_control_characters():
    # the whole set, not a sample: every control character (category Cc) except tab, plus the two
    # Unicode line / paragraph separators. Anything else is ordinary text and passes through.
    expected = set(range(0x00, 0x09)) | set(range(0x0a, 0x20)) | set(range(0x7f, 0xa0)) | {0x2028, 0x2029}
    assert set(map(ord, va._CTL.findall("".join(map(chr, range(0x110000)))))) == expected
    assert all(va._plain(chr(c)) == " " for c in expected)


def _only_warn_lines(err):
    return bool(err) and all(ln.startswith("[warn] ") for ln in err.splitlines())


def test_stderr_unread_file_warnings_stay_on_one_line(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(va, "MAX_FILE_BYTES", 200)
    big = "big" + FORGED + ".go"
    (tmp_path / big).write_text("package a\n// " + "A" * 300 + "\n")
    _, _, _, unread = va.run_audit(None, str(tmp_path), [big, "gone" + FORGED + ".go"], "m")
    assert len(unread) == 2
    err = capsys.readouterr().err
    assert "forged" in err and _only_warn_lines(err)


def test_stderr_cannot_locate_warning_stays_on_one_line(tmp_path, capsys):
    f = {"file": "nope" + FORGED + ".go", "line": "7" + FORGED, "type": "t", "attack": "a"}
    assert va.verify_one(None, str(tmp_path), f, "m")["verdict"] == {}
    err = capsys.readouterr().err
    assert "forged" in err and _only_warn_lines(err)


def test_stderr_cannot_locate_warning_still_says_when_the_line_is_missing(tmp_path, capsys):
    # a model that returned no "line" at all: the warning keeps saying so ("…:None")
    va.verify_one(None, str(tmp_path), {"file": "handlers/nope.go", "type": "t", "attack": "a"}, "m")
    assert "cannot locate handlers/nope.go:None " in capsys.readouterr().err


def test_stderr_deadcode_failure_warning_stays_on_one_line(tmp_path, monkeypatch, capsys):
    # a repo that does not build: deadcode's stderr quotes file names and source text from it
    monkeypatch.setattr(va, "_deadcode_bin", lambda: "deadcode")
    monkeypatch.setattr(va.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(
        a, 1, stdout="", stderr="./a" + FORGED + "b.go:1:1: syntax error"))
    assert va.load_deadcode(str(tmp_path)) is None
    err = capsys.readouterr().err
    assert "forged" in err and _only_warn_lines(err)
