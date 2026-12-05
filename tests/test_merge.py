import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import pre_push_check as ppc

LINE = "test_it(csrf_token = param.token || param.csrf_token, foobar)"


def secret(location: str, detail: str = LINE) -> ppc.Finding:
    return ppc.Finding("Blocker", "secret", location, "Possible secret in tracked file.", "rec", detail)


def test_line_shift_keeps_fingerprint():
    assert ppc.finding_fingerprint(secret("a.rb:10")) == ppc.finding_fingerprint(secret("a.rb:42"))


def test_changed_content_changes_fingerprint():
    assert ppc.finding_fingerprint(secret("a.rb:10")) != ppc.finding_fingerprint(secret("a.rb:10", "other"))


def test_identical_content_merges_across_files_and_lines():
    merged = ppc.merge_findings([secret("a.rb:1"), secret("a.rb:9"), secret("b.rb:3")])
    assert len(merged) == 1
    assert merged[0].locations == ["a.rb:1", "a.rb:9", "b.rb:3"]
    assert merged[0].location.startswith("[x3] ")


def test_contentless_findings_anchor_on_file():
    a = ppc.Finding("Warning", "ci", "w.yml:3", "m", "r")
    b = ppc.Finding("Warning", "ci", "w.yml:30", "m", "r")
    c = ppc.Finding("Warning", "ci", "x.yml:3", "m", "r")
    assert len(ppc.merge_findings([a, b, c])) == 2


def test_sync_survives_line_shift_and_checked_stays():
    with tempfile.TemporaryDirectory() as d:
        repo = Path(d)
        ppc.sync_ignore_file(repo, ppc.merge_findings([secret("a.rb:1")]))
        path = ppc.ignore_file_path(repo)
        path.write_text(path.read_text().replace("[ ]", "[x]"))
        checked, added, _ = ppc.sync_ignore_file(repo, ppc.merge_findings([secret("a.rb:7"), secret("c.rb:2")]))
        assert added == 0 and list(checked.values()) == [True]
        assert "a.rb:7; c.rb:2" in path.read_text()


def test_display_groups_lines_per_file_and_keeps_all_files():
    text = ppc.format_locations(["a.rb:1", "a.rb:9", "b.rb:3"])
    assert text == "[x3] a.rb:1,9; b.rb:3"
    many = ppc.format_locations([f"a.rb:{i}" for i in range(1, 16)] + ["z.rb:1"])
    assert "a.rb:1,2,3,4,5,6,7,8,9,10,...(+5)" in many and "z.rb:1" in many


def test_mark_match_highlights_assignment():
    out = ppc.mark_match(LINE, ppc.SECRET_PATTERN, extend=True)
    assert out == "test_it(**csrf_token = param.token** || param.csrf_token, foobar)"


def test_marked_does_not_change_fingerprint():
    a = secret("a.rb:1")
    b = secret("a.rb:1")
    b.marked = ppc.mark_match(LINE, ppc.SECRET_PATTERN, extend=True)
    assert ppc.finding_fingerprint(a) == ppc.finding_fingerprint(b)


def skip_section(repo: Path, body: str) -> None:
    text = f"# t\n\n{ppc.SKIP_SECTION_HEADING}\n\n```text\n{body}```\n\n## 未確認の指摘\n"
    (repo / ppc.IGNORE_FILE_NAME).write_text(text, encoding="utf-8")


def _git_repo(d: str) -> Path:
    import subprocess

    subprocess.run(["git", "init", "-q", d], check=True)
    return Path(d)


def test_skip_reason_flag_env_and_git_config():
    with tempfile.TemporaryDirectory() as d:
        repo = _git_repo(d)
        assert ppc.skip_reason(repo, False, {}) is None
        assert ppc.skip_reason(repo, True, {}) == "--skip"
        assert ppc.skip_reason(repo, False, {"PRE_PUSH_CHECK_SKIP": "1"})
        assert ppc.skip_reason(repo, False, {"PRE_PUSH_CHECK_SKIP": "0"}) is None
        import subprocess

        subprocess.run(["git", "-C", d, "config", "pre-push-check.skip", "true"], check=True)
        assert ppc.skip_reason(repo, False, {})


def test_main_skips_without_writing_ignore_file():
    with tempfile.TemporaryDirectory() as d:
        repo = _git_repo(d)
        assert ppc.main(["--repo", str(repo), "--skip"]) == 0
        assert not (repo / ppc.IGNORE_FILE_NAME).exists()


def test_skip_file_rules_and_matching():
    with tempfile.TemporaryDirectory() as d:
        repo = Path(d)
        skip_section(repo, "# fork\nRuff*  # lint\n\nshellcheck\nlocal-path\n")
        assert ppc.load_skip_rules(repo) == ["ruff*", "shellcheck", "local-path"]
        report = ppc.Report(ppc.Context.__new__(ppc.Context), skip_rules=ppc.load_skip_rules(repo))
        assert report.skipped_by("ruff check .")
        assert report.skipped_by("ruff format --check .")
        assert report.skipped_by("shellcheck")
        assert report.skipped_by("pytest") is None


def test_command_check_skipped_without_running():
    with tempfile.TemporaryDirectory() as d:
        repo = Path(d)
        report = ppc.Report(ppc.Context.__new__(ppc.Context), skip_rules=["ruff*"])
        ppc.add_command_check(report, "ruff check .", ["ruff", "check", "."], repo)
        assert [(c.label, c.status) for c in report.checks] == [("ruff check .", "skipped")]
        assert not report.findings


def test_main_drops_disabled_finding_kinds():
    with tempfile.TemporaryDirectory() as d:
        repo = _git_repo(d)
        (repo / "a.py").write_text("print('x')\nx = 'C:\\\\Users\\\\bob\\\\f'\n", encoding="utf-8")
        import subprocess

        subprocess.run(["git", "-C", d, "add", "."], check=True)
        skip_section(repo, "*\n")
        assert ppc.main(["--repo", d]) == 0


def test_skip_section_survives_sync_and_cache_write():
    with tempfile.TemporaryDirectory() as d:
        repo = Path(d)
        skip_section(repo, "ruff*\n")
        ppc.sync_ignore_file(repo, ppc.merge_findings([secret("a.rb:1")]))
        ppc.write_cache(repo, "k", {})
        assert ppc.load_skip_rules(repo) == ["ruff*"]
        ppc.sync_ignore_file(repo, [])
        assert (repo / ppc.IGNORE_FILE_NAME).exists()
        assert ppc.load_skip_rules(repo) == ["ruff*"]


def test_command_output_split_into_suppressible_findings():
    with tempfile.TemporaryDirectory() as d:
        repo = Path(d)
        (repo / "a.py").write_text("x = 1\nimport os\n", encoding="utf-8")
        out = "a.py:2:8: F401 [*] `os` imported but unused\nFound 1 error.\n"
        found = ppc.command_failure_findings("ruff check .", ["ruff", "check", "."], out, 1, repo, "Blocker")
        assert [(f.kind, f.location, f.detail) for f in found] == [("ruff", "a.py:2", "import os")]
        assert ppc.is_suppressible(found[0])
        (repo / "a.py").write_text("y = 0\nx = 1\nimport os\n", encoding="utf-8")
        shifted = ppc.command_failure_findings("ruff check .", ["ruff", "check", "."], out.replace("a.py:2", "a.py:3"), 1, repo, "Blocker")
        assert ppc.finding_fingerprint(found[0]) == ppc.finding_fingerprint(shifted[0])


def test_command_output_formats_and_fallback():
    repo = Path(".")
    fmt = ppc.command_failure_findings("ruff format --check .", ["ruff", "format", "--check", "."], "Would reformat: b.py\n", 1, repo, "Blocker")
    assert (fmt[0].kind, fmt[0].location) == ("ruff-format", "b.py")
    py = ppc.command_failure_findings("pytest", ["pytest"], "FAILED t/test_a.py::test_x - assert 1 == 2\n1 failed in 0.12s\n", 1, repo, "Blocker")
    assert py[0].kind == "pytest" and py[0].location == "t/test_a.py"
    fb1 = ppc.command_failure_findings("make test", ["make", "test"], "boom error\nran in 1.2s\n", 2, repo, "Blocker")
    fb2 = ppc.command_failure_findings("make test", ["make", "test"], "boom error\nran in 9.9s\n", 2, repo, "Blocker")
    other = ppc.command_failure_findings("make test", ["make", "test"], "different error\n", 2, repo, "Blocker")
    assert fb1[0].kind == "command" and ppc.is_suppressible(fb1[0])
    assert ppc.finding_fingerprint(fb1[0]) == ppc.finding_fingerprint(fb2[0])
    assert ppc.finding_fingerprint(fb1[0]) != ppc.finding_fingerprint(other[0])


def _git(repo: Path, *args: str) -> str:
    import subprocess

    return subprocess.run(["git", *args], cwd=repo, check=True, text=True, capture_output=True).stdout.strip()


def _repo_with_commits(root: Path, count: int) -> list[str]:
    _git(root, "init", "-q", "-b", "main")
    shas = []
    for i in range(count):
        (root / "f.txt").write_text(str(i))
        _git(root, "add", "f.txt")
        _git(root, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", f"c{i}")
        shas.append(_git(root, "rev-parse", "HEAD"))
    return shas


def test_parse_push_lines_drops_deletions():
    zero = "0" * 40
    text = f"refs/heads/a {'1' * 40} refs/heads/a {zero}\n(delete) {zero} refs/heads/b {'2' * 40}\n"
    targets = ppc.parse_push_lines("fork", text)
    assert [(t.remote, t.local_ref) for t in targets] == [("fork", "refs/heads/a")]


def test_push_range_uses_remote_sha_from_hook():
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        shas = _repo_with_commits(repo, 3)
        target = ppc.PushTarget("fork", "refs/heads/main", shas[2], "refs/heads/main", shas[0])
        ctx = ppc.build_context(repo, target)
        assert ctx.push_range == f"{shas[0]}..{shas[2]}"
        assert ctx.commit_count == 2
        assert ctx.upstream == "fork main"


def test_push_range_for_new_branch_covers_unpushed_history():
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        shas = _repo_with_commits(repo, 3)
        target = ppc.PushTarget("fork", "refs/heads/main", shas[2], "refs/heads/main", "0" * 40)
        assert ppc.push_range_for(repo, target) == shas[2]
        _git(repo, "update-ref", "refs/remotes/fork/old", shas[1])
        assert ppc.push_range_for(repo, target) == f"{shas[1]}..{shas[2]}"


def test_foreign_global_hooks_detects_unmanaged_hooks():
    with tempfile.TemporaryDirectory() as tmp:
        hooks = Path(tmp)
        (hooks / "pre-push").write_text(f"#!/bin/sh\n{ppc.HOOK_MARKER}\n")
        (hooks / "pre-commit").write_text("#!/bin/sh\nlefthook run pre-commit\n")
        (hooks / "pre-push.old").write_text("#!/bin/sh\n")
        for path in hooks.iterdir():
            path.chmod(0o755)
        assert ppc.foreign_global_hooks(hooks) == ["pre-commit"]


def test_print_outcome_lists_blockers(capsys):
    findings = [secret("a.rb:1"), ppc.Finding("Warning", "shellcheck", "x.sh:1", "w", "rec")]
    assert ppc.print_outcome(findings) == 1
    err = capsys.readouterr().err
    assert "PUSH BLOCKED by 1 Blocker" in err and "[secret] a.rb:1" in err
    assert ppc.print_outcome(findings[1:]) == 0
    assert "does not stop the push" in capsys.readouterr().err


def test_report_lists_blockers_first_with_counts(capsys):
    ctx = ppc.Context(Path("."), "main", None, "HEAD", 1, 1, "", "")
    report = ppc.Report(ctx)
    report.findings = [
        ppc.Finding("Note", "n", "a", "m", "r"),
        ppc.Finding("Warning", "w", "b", "m", "r"),
        ppc.Finding("Blocker", "b", "c", "m", "r"),
    ]
    ppc.print_report(report)
    out = capsys.readouterr().out
    assert out.splitlines()[1] == "Blocker 1 / Warning 1 / Note 1"
    assert out.index("| Blocker |") < out.index("| Warning |") < out.index("| Note |")
    assert "working tree: clean" in out


def test_check_line_indents_multiline_output():
    text = ppc.format_check_line(ppc.CheckRun("shellcheck", "failed", "a.sh:1: x\na.sh:2: y", 0.5))
    assert text == "- failed [500ms]: shellcheck - a.sh:1: x\n    a.sh:2: y"


def test_progress_without_terminal_keeps_every_line(capsys):
    ppc.timed_call("step", lambda: None)
    err = capsys.readouterr().err
    assert "start step" in err and "done step" in err and "\x1b" not in err
