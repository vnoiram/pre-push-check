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
