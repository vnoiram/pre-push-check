#!/usr/bin/env python3
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable, Iterable, TypeVar


TOOL_DIR = Path(__file__).resolve().parent
HOOK_MARKER = "# managed-by: pre-push-check"
DEFAULT_HOOK = "pre-push"

IGNORE_FILE_NAME = ".pre-push-check-ignore.md"
SKIP_SECTION_HEADING = "## スキップ設定（項目ごとに無効化）"
SKIP_EXAMPLE_LINES = [
    "# 1行1パターン（大文字小文字無視のglob）。例:",
    "# ruff*",
    "# shellcheck",
    "# local-path",
]
LEGACY_CACHE_FILE_NAME = ".pre-push-check-cache.json"
IGNORE_CACHE_START = "<!-- pre-push-check-cache"
IGNORE_CACHE_END = "pre-push-check-cache -->"
IGNORE_TABLE_HEADER = "| 済 | ID | 重大度 | 種別 | 検出箇所 | 説明 | 検出内容 |"
IGNORE_TABLE_SEP = "|---|---|---|---|---|---|---|"
IGNORE_ROW_PATTERN = re.compile(
    r"^\|\s*\[([ xX])\]\s*\|\s*([0-9a-f]{12})\s*\|\s*([^|]*)\|\s*([^|]*)\|\s*([^|]*)\|\s*([^|]*)\|\s*(.*?)\s*\|\s*$"
)
# Kinds with no specific location/content to anchor a fingerprint to (a plain yes/no repo-state
# check, or a tool crash with no diagnostics). These are always reported fresh and never enter the
# ignore table. Failed quality commands are NOT in this set: their output is split into one
# finding per diagnostic (see command_failure_findings) so each can be checked off individually.
NON_SUPPRESSIBLE_KINDS = {"upstream", "remote", "gitleaks-error"}

SECRET_PATTERN = re.compile(
    r"(AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|"
    r"(?:api[_-]?key|password|token)\s*(?::(?!=)|=(?!=)))",
    re.IGNORECASE,
)
CONFLICT_PATTERN = re.compile(r"^(<<<<<<<|=======|>>>>>>>)")
DEBUG_PATTERN = re.compile(
    r"(console\.log\(|\bdebugger\b|fmt\.Println\(|Write-Host\b|dbg!\(|var_dump\()"  # pre-push-check: ignore-debug
)
DEBUG_EXTENSIONS = {
    ".c",
    ".cc",
    ".cpp",
    ".cs",
    ".go",
    ".java",
    ".js",
    ".jsx",
    ".kt",
    ".php",
    ".ps1",
    ".psm1",
    ".py",
    ".rb",
    ".rs",
    ".sh",
    ".ts",
    ".tsx",
}
GENERATED_PARTS = {
    ".pytest_cache",
    "__pycache__",
    "bin",
    "build",
    "coverage",
    "dist",
    "node_modules",
    "obj",
    "target",
    "vendor",
}
LARGE_FILE_BYTES = 5 * 1024 * 1024

LOCAL_PATH_PATTERN = re.compile(
    r"(/home/[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+|C:\\Users\\[A-Za-z0-9._ -]+)",
    re.IGNORECASE,
)
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+$")
PRIVATE_EMAIL_DOMAINS = {"gmail.com", "icloud.com", "outlook.com", "hotmail.com", "yahoo.com"}
GITIGNORE_PATTERNS = {
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "__pycache__/",
    "node_modules/",
    "dist/",
    "build/",
    "target/",
    "bin/",
    "obj/",
}
DECLARED_COMMAND_TARGETS = ("lint", "typecheck", "check", "build", "test")
NODE_LOCKFILES = ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb")
DOTNET_SOLUTION_EXTENSIONS = {".sln", ".slnx"}
DOTNET_PROJECT_EXTENSIONS = {".csproj", ".fsproj", ".vbproj"} | DOTNET_SOLUTION_EXTENSIONS
SHELL_EXTENSIONS = {".sh", ".bash", ".zsh"}
POWERSHELL_EXTENSIONS = {".ps1", ".psm1", ".psd1"}
T = TypeVar("T")


@dataclass
class Finding:
    severity: str
    kind: str
    location: str
    message: str
    recommendation: str
    detail: str = ""
    # Every place this finding occurs once identical findings are merged (see merge_findings).
    # Empty means "just `location`".
    locations: list[str] = field(default_factory=list)
    # `detail` with the matched span wrapped in `**` for display only; never part of the fingerprint.
    marked: str = ""


@dataclass
class CheckRun:
    label: str
    status: str
    detail: str = ""
    duration_seconds: float | None = None


@dataclass
class Context:
    repo: Path
    branch: str
    upstream: str | None
    push_range: str
    commit_count: int
    changed_files: int
    status: str
    remotes: str


@dataclass
class Report:
    context: Context
    findings: list[Finding] = field(default_factory=list)
    checks: list[CheckRun] = field(default_factory=list)
    executed_commands: set[tuple[str, ...]] = field(default_factory=set)
    cache_key: str = ""
    check_cache: dict[str, dict[str, object]] = field(default_factory=dict)
    next_check_cache: dict[str, dict[str, object]] = field(default_factory=dict)
    skip_rules: list[str] = field(default_factory=list)

    def skipped_by(self, *names: str) -> str | None:
        """Return the first skip rule matching any of the names (case-insensitive glob)."""
        for rule in self.skip_rules:
            if any(fnmatch.fnmatchcase(name.lower(), rule) for name in names):
                return rule
        return None

    @property
    def verdict(self) -> str:
        if any(f.severity == "Blocker" for f in self.findings):
            return "要修正（Blocker あり）"
        if any(f.severity == "Warning" for f in self.findings):
            return "要判断（Warning・確認事項あり）"
        return "PUSH 可"


LOCATION_POSITION_SUFFIX = re.compile(r":\d+(?:@[0-9a-f]+)?$|@[0-9a-f]+$")
MAX_DISPLAYED_LINES = 10


def finding_fingerprint(finding: Finding) -> str:
    """Identify a finding by what was matched, not by where it sits.

    With matched content (`detail`), the location is left out entirely so the same content is one
    finding wherever it appears, and moving it to another line/file keeps its identity. Without
    content, the location is the only anchor, but its line number / commit suffix is dropped so a
    line shift does not make the finding look new.
    """
    anchor = "" if finding.detail else LOCATION_POSITION_SUFFIX.sub("", finding.location)
    digest = hashlib.sha1(
        f"{finding.kind}\x1f{anchor}\x1f{finding.message}\x1f{finding.detail}".encode("utf-8")
    ).hexdigest()
    return digest[:12]


def mark_match(text: str, pattern: re.Pattern[str], extend: bool = False) -> str:
    """Wrap the first `pattern` match in Markdown bold. `extend` widens it to the whole
    identifier on the left and the assigned value on the right (for `key = value` hits)."""
    match = pattern.search(text)
    if not match:
        return text
    start, end = match.span()
    if extend:
        while start > 0 and re.match(r"[\w.-]", text[start - 1]):
            start -= 1
        tail = re.match(r"\s*[^\s,;)]*", text[end:])
        end += tail.end() if tail else 0
    return f"{text[:start]}**{text[start:end]}**{text[end:]}"


def merge_findings(findings: list[Finding]) -> list[Finding]:
    """Collapse findings with the same fingerprint into one, keeping every location."""
    merged: dict[str, Finding] = {}
    for finding in findings:
        key = finding_fingerprint(finding)
        places = finding.locations or [finding.location]
        existing = merged.get(key)
        if existing is None:
            merged[key] = replace(finding, locations=list(dict.fromkeys(places)))
            continue
        for place in places:
            if place not in existing.locations:
                existing.locations.append(place)
    result = list(merged.values())
    for finding in result:
        finding.location = format_locations(finding.locations)
    return result


def format_locations(locations: list[str]) -> str:
    """Group occurrences by file so every file name stays visible: `a.rb:1,9; b.rb:3`."""
    by_file: dict[str, list[str]] = {}
    for place in locations:
        match = LOCATION_POSITION_SUFFIX.search(place)
        if match and match.group(0).startswith(":"):
            file_name, position = place[: match.start()], place[match.start() + 1 :]
        else:
            file_name, position = place, ""
        by_file.setdefault(file_name, [])
        if position:
            by_file[file_name].append(position)
    parts = []
    for file_name, positions in by_file.items():
        shown = positions[:MAX_DISPLAYED_LINES]
        text = f"{file_name}:{','.join(shown)}" if shown else file_name
        if len(positions) > len(shown):
            text += f",...(+{len(positions) - len(shown)})"
        parts.append(text)
    joined = "; ".join(parts)
    return f"[x{len(locations)}] {joined}" if len(locations) > 1 else joined


def is_suppressible(finding: Finding) -> bool:
    return finding.kind not in NON_SUPPRESSIBLE_KINDS


def ignore_file_path(repo: Path) -> Path:
    return repo / IGNORE_FILE_NAME


def escape_table_cell(text: str) -> str:
    return text.replace("\r", "").replace("\n", "\\n").replace("|", "\\|")


def parse_ignore_table(path: Path) -> dict[str, tuple[bool, str, str, str, str, str]]:
    rows: dict[str, tuple[bool, str, str, str, str, str]] = {}
    for line in read_text_if_exists(path).splitlines():
        match = IGNORE_ROW_PATTERN.match(line)
        if not match:
            continue
        checked = match.group(1).lower() == "x"
        fingerprint = match.group(2)
        severity, kind, location, message, detail = (g.strip() for g in match.groups()[2:])
        rows[fingerprint] = (checked, severity, kind, location, message, detail)
    return rows


def render_ignore_cache(cache: dict[str, object] | None) -> list[str]:
    if not cache:
        return []
    return [
        IGNORE_CACHE_START,
        json.dumps(cache, indent=2, sort_keys=True),
        IGNORE_CACHE_END,
        "",
    ]


def parse_ignore_cache(text: str) -> dict[str, object]:
    start = text.find(IGNORE_CACHE_START)
    if start == -1:
        return {}
    start += len(IGNORE_CACHE_START)
    end = text.find(IGNORE_CACHE_END, start)
    if end == -1:
        return {}
    try:
        data = json.loads(text[start:end].strip())
    except json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


def render_ignore_rows(rows: dict[str, tuple[bool, str, str, str, str, str]]) -> list[str]:
    lines = [IGNORE_TABLE_HEADER, IGNORE_TABLE_SEP]
    for fingerprint, (checked, severity, kind, location, message, detail) in rows.items():
        box = "[x]" if checked else "[ ]"
        lines.append(
            f"| {box} | {fingerprint} | {escape_table_cell(severity)} | {escape_table_cell(kind)} | "
            f"{escape_table_cell(location)} | {escape_table_cell(message)} | {escape_table_cell(detail)} |"
        )
    return lines


def render_ignore_table(
    rows: dict[str, tuple[bool, str, str, str, str, str]],
    cache: dict[str, object] | None = None,
    skip_lines: list[str] | None = None,
) -> str:
    pending = {fp: row for fp, row in rows.items() if not row[0]}
    pending_blockers = {fp: row for fp, row in pending.items() if row[1] == "Blocker"}
    pending_other = {fp: row for fp, row in pending.items() if row[1] != "Blocker"}
    ignored = {fp: row for fp, row in rows.items() if row[0]}
    lines = [
        "# pre-push-check 誤検知一覧",
        "",
        "このファイルは pre-push-check が自動生成・更新します。",
        "誤検知だと判断した行の `[ ]` を `[x]` に変更すると、次回実行時に「誤検知として無視中」に移動し、"
        "以後その指摘は無視されます。",
        "このファイルは `.gitignore` に自動追加され、同じリポジトリの前回OKキャッシュも末尾に保存します。",
        "どちらもリポジトリ単位のローカル情報なので、同時に複数のリポジトリで実行しても共有されません。",
        "",
        SKIP_SECTION_HEADING,
        "",
        "fork など管理外のリポジトリで、特定のチェックだけ無効化したいときに下のブロックへ書きます"
        "（コマンド名 / スタック名 / フェーズ名 / 検出種別。`*` で全部）。",
        "一致したコマンドは実行されず、一致した検出は報告されません。",
        "",
        "```text",
        *(skip_lines if skip_lines else SKIP_EXAMPLE_LINES),
        "```",
        "",
        "## 未確認の指摘",
        "",
    ]
    lines.append("### blocker")
    lines.append("")
    lines.extend(render_ignore_rows(pending_blockers) if pending_blockers else ["(なし)"])
    lines.append("")
    lines.append("### other")
    lines.append("")
    lines.extend(render_ignore_rows(pending_other) if pending_other else ["(なし)"])
    lines.append("")
    lines.append("## 誤検知として無視中（チェック済み）")
    lines.append("")
    lines.extend(render_ignore_rows(ignored) if ignored else ["(なし)"])
    lines.append("")
    if cache:
        lines.append("## 内部キャッシュ（前回OKキャッシュ、手動編集不要）")
        lines.append("")
        lines.extend(render_ignore_cache(cache))
    return "\n".join(lines)


def ensure_gitignore_entry(repo: Path) -> None:
    gitignore = repo / ".gitignore"
    text = read_text_if_exists(gitignore)
    existing = {line.strip() for line in text.splitlines()}
    missing = [name for name in (IGNORE_FILE_NAME,) if name not in existing]
    if not missing:
        return
    prefix = "" if not text or text.endswith("\n") else "\n"
    with gitignore.open("a", encoding="utf-8") as fh:
        fh.write(prefix + "\n".join(missing) + "\n")


def sync_ignore_file(repo: Path, findings: list[Finding]) -> tuple[dict[str, bool], int, int]:
    path = ignore_file_path(repo)
    existing_text = read_text_if_exists(path)
    existing_rows = parse_ignore_table(path)
    cache = parse_ignore_cache(existing_text)
    skip_lines = parse_skip_section(existing_text)
    suppressible = [f for f in findings if is_suppressible(f)]
    current_fingerprints = {finding_fingerprint(f) for f in suppressible}
    rows = {fp: row for fp, row in existing_rows.items() if fp in current_fingerprints}
    removed = len(existing_rows) - len(rows)
    added = 0
    refreshed = 0
    for finding in suppressible:
        fingerprint = finding_fingerprint(finding)
        if fingerprint in rows:
            old = rows[fingerprint]
            if old[3] != finding.location:
                rows[fingerprint] = (*old[:3], finding.location, *old[4:])
                refreshed += 1
        else:
            rows[fingerprint] = (
                False,
                finding.severity,
                finding.kind,
                finding.location,
                finding.message,
                finding.marked or finding.detail,
            )
            added += 1
    if added or removed or refreshed:
        if rows or cache or skip_rules_from_lines(skip_lines):
            atomic_write_text(path, render_ignore_table(rows, cache, skip_lines))
        elif path.exists():
            path.unlink()
    ensure_gitignore_entry(repo)
    return {fingerprint: row[0] for fingerprint, row in rows.items()}, added, removed


def legacy_cache_file_path(repo: Path) -> Path:
    return repo / LEGACY_CACHE_FILE_NAME


def load_cache(repo: Path, cache_key: str) -> dict[str, dict[str, object]]:
    data = parse_ignore_cache(read_text_if_exists(ignore_file_path(repo)))
    if not data:
        try:
            data = json.loads(legacy_cache_file_path(repo).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = {}
    if data.get("cache_key") != cache_key:
        return {}
    checks = data.get("checks", {})
    return checks if isinstance(checks, dict) else {}


def write_cache(repo: Path, cache_key: str, checks: dict[str, dict[str, object]]) -> None:
    path = ignore_file_path(repo)
    rows = parse_ignore_table(path)
    skip_lines = parse_skip_section(read_text_if_exists(path))
    cache = {
        "version": 1,
        "cache_key": cache_key,
        "checks": checks,
    }
    atomic_write_text(path, render_ignore_table(rows, cache, skip_lines))
    ensure_gitignore_entry(repo)


def repo_state_cache_key(repo: Path, push_range: str) -> str:
    parts = [
        git_output(repo, ["rev-parse", "HEAD"]),
        push_range,
        git_output(repo, ["status", "--porcelain=v1", "--untracked-files=all"]),
        git_output(repo, ["diff", "HEAD", "--binary"]),
    ]
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()


def cache_entry_key(kind: str, label: str, command: list[str] | None = None) -> str:
    command_text = " ".join(command or [])
    return hashlib.sha1(f"{kind}\x1f{label}\x1f{command_text}".encode("utf-8")).hexdigest()


def cache_check_run(report: Report, key: str, check: CheckRun) -> None:
    if check.status != "ok":
        return
    report.next_check_cache[key] = {
        "label": check.label,
        "detail": check.detail,
        "duration_seconds": check.duration_seconds,
    }


def cached_check_run(report: Report, key: str, label: str) -> bool:
    entry = report.check_cache.get(key)
    if not entry:
        return False
    detail = str(entry.get("detail") or "previous ok result reused")
    previous_duration = entry.get("duration_seconds")
    if isinstance(previous_duration, (int, float)):
        detail = f"{detail}; previous duration={format_duration(float(previous_duration))}"
    report.checks.append(CheckRun(label, "cached-pass", detail))
    report.next_check_cache[key] = entry
    PROGRESS.status(f"cached-pass {label}")
    return True


def run(
    command: list[str],
    cwd: Path,
    check: bool = False,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=cwd,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=check,
    )


def format_duration(seconds: float) -> str:
    if seconds < 1:
        return f"{seconds * 1000:.0f}ms"
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, remainder = divmod(seconds, 60)
    return f"{int(minutes)}m{remainder:04.1f}s"


SLOW_STEP_SECONDS = 1.0


def color_enabled(stream) -> bool:
    """ANSI styling only for an interactive terminal; honours NO_COLOR and TERM=dumb."""
    if os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return False
    return bool(getattr(stream, "isatty", lambda: False)())


def style(text: str, code: str, stream) -> str:
    return f"\x1b[{code}m{text}\x1b[0m" if color_enabled(stream) else text


class Progress:
    """Progress on stderr.

    On a terminal, the step in progress is one self-overwriting line and only steps slower than
    SLOW_STEP_SECONDS stay on screen, so a fast run does not bury the result. Elsewhere (logs, CI,
    agents) every start/done line is kept so a stalled step can still be identified.
    """

    def __init__(self) -> None:
        self.transient = False

    @property
    def live(self) -> bool:
        return os.environ.get("TERM") != "dumb" and sys.stderr.isatty()

    def clear(self) -> None:
        if self.transient:
            sys.stderr.write("\r\x1b[K")
            sys.stderr.flush()
            self.transient = False

    def line(self, message: str) -> None:
        self.clear()
        print(f"pre-push-check: {message}", file=sys.stderr, flush=True)

    def status(self, message: str) -> None:
        if not self.live:
            self.line(message)
            return
        self.clear()
        width = shutil.get_terminal_size((80, 20)).columns
        text = f"pre-push-check: {message} ..."
        if len(text) >= width:
            text = text[: max(width - 4, 10)] + "..."
        sys.stderr.write(style(text, "2", sys.stderr))
        sys.stderr.flush()
        self.transient = True

    def step_done(self, label: str, elapsed: float) -> None:
        if self.live and elapsed < SLOW_STEP_SECONDS:
            self.clear()
            return
        self.line(f"done {label} ({format_duration(elapsed)})")


PROGRESS = Progress()


def print_progress(message: str) -> None:
    PROGRESS.line(message)


def parse_skip_section(text: str) -> list[str]:
    """Raw lines of the skip-settings section of the ignore file (fence markers excluded)."""
    lines = text.splitlines()
    try:
        start = lines.index(SKIP_SECTION_HEADING) + 1
    except ValueError:
        return []
    section: list[str] = []
    in_fence = False
    for line in lines[start:]:
        if line.startswith("## "):
            break
        if line.strip().startswith("```"):
            if in_fence:
                break
            in_fence = True
            continue
        if in_fence:
            section.append(line)
    return section


def skip_rules_from_lines(lines: list[str]) -> list[str]:
    rules = []
    for line in lines:
        line = line.split("#", 1)[0].strip().lower()
        if line:
            rules.append(line)
    return rules


def load_skip_rules(repo: Path) -> list[str]:
    """Per-item skip rules from the skip-settings section of `.pre-push-check-ignore.md`."""
    return skip_rules_from_lines(parse_skip_section(read_text_if_exists(ignore_file_path(repo))))


def skip_if_disabled(report: Report, label: str, *aliases: str) -> bool:
    rule = report.skipped_by(label, *aliases)
    if rule is None:
        return False
    report.checks.append(CheckRun(label, "skipped", f"disabled by {IGNORE_FILE_NAME} ({rule})"))
    return True


def timed_call(label: str, action: Callable[[], T]) -> tuple[T, float]:
    PROGRESS.status(f"start {label}")
    started = time.perf_counter()
    try:
        result = action()
    except Exception:
        elapsed = time.perf_counter() - started
        print_progress(f"failed {label} ({format_duration(elapsed)})")
        raise
    elapsed = time.perf_counter() - started
    PROGRESS.step_done(label, elapsed)
    return result, elapsed


def add_phase_check(report: Report, label: str, action: Callable[[], None]) -> None:
    if skip_if_disabled(report, f"phase: {label}", label):
        return
    _, elapsed = timed_call(label, action)
    report.checks.append(CheckRun(f"phase: {label}", "ok", duration_seconds=elapsed))


def add_cacheable_clean_phase_check(report: Report, label: str, action: Callable[[], None]) -> None:
    if skip_if_disabled(report, f"phase: {label}", label):
        return
    cache_key = cache_entry_key("phase", label)
    if cached_check_run(report, cache_key, f"phase: {label}"):
        return
    finding_count = len(report.findings)
    _, elapsed = timed_call(label, action)
    check = CheckRun(f"phase: {label}", "ok", duration_seconds=elapsed)
    report.checks.append(check)
    if len(report.findings) == finding_count:
        cache_check_run(report, cache_key, check)


def command_exists(name: str) -> bool:
    return shutil.which(name) is not None


def venv_executable(repo: Path, name: str) -> Path | None:
    candidates = []
    for venv_name in (".venv", "venv"):
        venv = repo / venv_name
        candidates.extend(
            (
                venv / "bin" / name,
                venv / "Scripts" / name,
                venv / "Scripts" / f"{name}.exe",
            )
        )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def git(repo: Path, args: list[str], check: bool = False) -> subprocess.CompletedProcess[str]:
    return run(["git", *args], repo, check)


def repo_root(path: Path) -> Path:
    proc = run(["git", "rev-parse", "--show-toplevel"], path)
    if proc.returncode != 0:
        raise SystemExit(f"not a git repository: {path}")
    return Path(proc.stdout.strip()).resolve()


def git_output(repo: Path, args: list[str]) -> str:
    proc = git(repo, args)
    return proc.stdout.strip() if proc.returncode == 0 else ""


def tracked_files(repo: Path) -> list[str]:
    proc = git(repo, ["ls-files"])
    if proc.returncode != 0:
        return []
    return [line for line in proc.stdout.splitlines() if line]


def path_matches_any(name: str, patterns: Iterable[str]) -> bool:
    normalized = name.replace("\\", "/")
    parts = normalized.split("/")
    for pattern in patterns:
        clean = pattern.rstrip("/")
        if pattern.endswith("/") and clean in parts:
            return True
        if fnmatch.fnmatch(normalized, pattern) or any(fnmatch.fnmatch(part, clean) for part in parts):
            return True
    return False


def has_file(repo: Path, *names: str) -> bool:
    return any((repo / name).exists() for name in names)


def has_suffix(repo: Path, suffixes: Iterable[str]) -> bool:
    suffix_set = set(suffixes)
    return any((repo / name).suffix in suffix_set for name in tracked_files(repo))


def read_text_if_exists(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def acquire_repo_lock(repo: Path) -> Path:
    lock = repo / f"{IGNORE_FILE_NAME}.lock"
    started = time.monotonic()
    while True:
        try:
            lock.mkdir()
            return lock
        except FileExistsError:
            if time.monotonic() - started > 30:
                raise SystemExit(f"timed out waiting for pre-push-check lock: {lock}")
            time.sleep(0.1)


def release_repo_lock(lock: Path) -> None:
    try:
        lock.rmdir()
    except OSError:
        pass


def cleanup_legacy_cache(repo: Path) -> None:
    try:
        legacy_cache_file_path(repo).unlink()
    except FileNotFoundError:
        return
    except OSError:
        return


def display_path(repo: Path, path: str) -> str:
    candidate = Path(path)
    try:
        return candidate.relative_to(repo).as_posix()
    except ValueError:
        return candidate.as_posix()


def make_target_exists(repo: Path, target: str) -> bool:
    makefile = repo / "Makefile"
    if not makefile.exists():
        makefile = repo / "makefile"
    text = read_text_if_exists(makefile)
    return bool(re.search(rf"^(?:[A-Za-z0-9_.-]+\s+)*{re.escape(target)}\s*:", text, re.MULTILINE))


def just_recipe_exists(repo: Path, target: str) -> bool:
    justfile = repo / "justfile"
    if not justfile.exists():
        justfile = repo / "Justfile"
    text = read_text_if_exists(justfile)
    return bool(re.search(rf"^{re.escape(target)}(?:\s|:)", text, re.MULTILINE))


ZERO_SHA = re.compile(r"^0+$")


@dataclass
class PushTarget:
    """One `<local ref> <local sha> <remote ref> <remote sha>` line git feeds a pre-push hook."""

    remote: str
    local_ref: str
    local_sha: str
    remote_ref: str
    remote_sha: str


def parse_push_lines(remote: str, text: str) -> list[PushTarget]:
    """Parse pre-push stdin, dropping branch deletions (nothing is uploaded for those)."""
    targets = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 4 or ZERO_SHA.match(parts[1]):
            continue
        targets.append(PushTarget(remote, *parts))
    return targets


def push_range_for(repo: Path, target: PushTarget) -> str:
    """Range of commits this push uploads to `target.remote`, as one `git log` argument."""
    local = target.local_sha
    if not ZERO_SHA.match(target.remote_sha) and git(repo, ["cat-file", "-e", f"{target.remote_sha}^{{commit}}"]).returncode == 0:
        return f"{target.remote_sha}..{local}"
    # New branch on the remote: everything not already on any of that remote's branches.
    new = git_output(repo, ["rev-list", "--topo-order", "--reverse", local, "--not", f"--remotes={target.remote}"]).splitlines()
    if not new:
        return f"{local}..{local}"
    parent = git(repo, ["rev-parse", "--verify", "-q", f"{new[0]}^"])
    return f"{parent.stdout.strip()}..{local}" if parent.returncode == 0 else local


def build_context(repo: Path, target: PushTarget | None = None) -> Context:
    branch = git_output(repo, ["rev-parse", "--abbrev-ref", "HEAD"]) or "unknown"
    if target:
        upstream: str | None = f"{target.remote} {target.remote_ref.removeprefix('refs/heads/')}"
        push_range = push_range_for(repo, target)
    else:
        upstream_proc = git(repo, ["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"])
        upstream = upstream_proc.stdout.strip() if upstream_proc.returncode == 0 else None
        push_range = f"{upstream}..HEAD" if upstream else "HEAD"
    commit_count_text = git_output(repo, ["rev-list", "--count", push_range])
    if ".." in push_range:
        changed_files_text = git_output(repo, ["diff", "--name-only", push_range])
    else:
        changed_files_text = git_output(repo, ["ls-files"])
    return Context(
        repo=repo,
        branch=branch,
        upstream=upstream,
        push_range=push_range,
        commit_count=int(commit_count_text or "0"),
        changed_files=len([line for line in changed_files_text.splitlines() if line]),
        status=git_output(repo, ["status", "--short"]),
        remotes=git_output(repo, ["remote", "-v"]),
    )


def add_command_check(report: Report, label: str, command: list[str], cwd: Path, blocker: bool = True) -> None:
    if skip_if_disabled(report, label, command[0]):
        return
    key = tuple(command)
    if key in report.executed_commands:
        report.checks.append(CheckRun(label, "skipped", "same command already executed"))
        return
    report.executed_commands.add(key)
    cache_key = cache_entry_key("command", label, command)
    if cached_check_run(report, cache_key, label):
        return
    proc, elapsed = timed_call(f"command: {label}", lambda: run(command, cwd))
    detail = proc.stdout.strip()
    if proc.returncode == 0:
        check = CheckRun(label, "ok", duration_seconds=elapsed)
        report.checks.append(check)
        cache_check_run(report, cache_key, check)
        return
    if len(detail) > 1000:
        detail = f"{detail[:1000]}\n... truncated ..."
    report.checks.append(CheckRun(label, "failed", detail, elapsed))
    report.findings.extend(
        command_failure_findings(label, command, proc.stdout, proc.returncode, cwd, "Blocker" if blocker else "Warning")
    )


DIAGNOSTIC_PATTERN = re.compile(r"^(?P<file>[^\s:][^:]*?):(?P<line>\d+)(?::\d+)?:\s*(?P<msg>\S.*)$")
REFORMAT_PATTERN = re.compile(r"^Would reformat: (?P<file>.+)$")
PYTEST_FAILURE_PATTERN = re.compile(r"^(?:FAILED|ERROR) (?P<node>\S+)(?: - (?P<msg>.*))?$")
TIMING_PATTERN = re.compile(r"\b\d+(?:\.\d+)?\s*(?:ms|s|seconds?)\b")
ANSI_PATTERN = re.compile(r"\x1b\[[0-9;]*m")


def command_kind(command: list[str]) -> str:
    kind = Path(command[0]).name.lower()
    if len(command) > 1 and command[1] in {"format", "fmt"}:
        kind += "-format"
    return kind


def source_line(repo: Path, file_name: str, line_no: int) -> str:
    try:
        lines = (repo / file_name).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    return lines[line_no - 1].strip() if 0 < line_no <= len(lines) else ""


def command_failure_findings(
    label: str, command: list[str], output: str, returncode: int, repo: Path, severity: str
) -> list[Finding]:
    """Split a failed command's output into one suppressible finding per diagnostic.

    Recognises `file:line[:col]: message` (ruff concise, shellcheck gcc, gcc/clang, eslint
    unix, mypy, ...), `Would reformat: file` and pytest `FAILED node - reason`. The matched
    source line is the fingerprint content, so line shifts keep a checked-off row checked.
    Output with no recognisable diagnostics falls back to one finding keyed on its error lines.
    """
    kind = command_kind(command)
    recommendation = f"Fix it, or mark it `[x]` in {IGNORE_FILE_NAME} if it is an accepted false positive."
    findings: list[Finding] = []
    for raw in ANSI_PATTERN.sub("", output).splitlines():
        line = raw.strip()
        if match := REFORMAT_PATTERN.match(line):
            findings.append(Finding(severity, kind, match["file"], f"{kind}: file would be reformatted.", recommendation))
        elif match := PYTEST_FAILURE_PATTERN.match(line):
            findings.append(Finding(severity, kind, match["node"].split("::")[0], f"{kind}: {match['node']} {match['msg'] or ''}".strip(), recommendation))
        elif match := DIAGNOSTIC_PATTERN.match(line):
            line_no = int(match["line"])
            text = source_line(repo, match["file"], line_no)
            findings.append(
                Finding(severity, kind, f"{match['file']}:{line_no}", f"{kind}: {match['msg']}", recommendation, text)
            )
    if findings:
        return findings
    lines = [ANSI_PATTERN.sub("", ln).strip() for ln in output.splitlines() if ln.strip()]
    errors = [ln for ln in lines if re.search(r"error|fail|warning|panic|fatal", ln, re.I)]
    detail = " / ".join(TIMING_PATTERN.sub("", ln) for ln in (errors or lines[-3:])[:5])
    return [
        Finding(
            severity,
            "command",
            ".",
            f"`{label}` failed with exit code {returncode}",
            "Fix the failing command before pushing, or mark it `[x]` if accepted.",
            detail,
        )
    ]


def truncated(text: str, limit: int = 1000) -> str:
    if len(text) <= limit:
        return text
    return f"{text[:limit]}\n... truncated ..."


def load_gitleaks_findings(report_path: Path) -> list[dict[str, object]]:
    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    return data if isinstance(data, list) else []


def gitleaks_finding(leak: dict[str, object]) -> Finding:
    file_name = str(leak.get("File") or "git history")
    start_line = leak.get("StartLine")
    location = file_name
    if isinstance(start_line, int) and start_line > 0:
        location = f"{file_name}:{start_line}"
    commit = str(leak.get("Commit") or "")
    if commit:
        location = f"{location}@{commit[:12]}"

    rule = str(leak.get("RuleID") or leak.get("Description") or "gitleaks")
    match = str(leak.get("Match") or leak.get("Secret") or leak.get("Fingerprint") or "")
    fingerprint = str(leak.get("Fingerprint") or "")
    # gitleaks' own fingerprint embeds file:line:commit, which would make the finding look new
    # whenever it moves; only fall back to it when there is no matched content.
    detail_parts = [part for part in (f"rule={rule}", match or fingerprint) if part]
    detail = "; ".join(detail_parts)
    return Finding(
        "Blocker",
        "secret-history",
        location,
        "gitleaks detected a possible secret.",
        "If this is an intentional test fixture, mark it `[x]` in .pre-push-check-ignore.md; otherwise remove it and rotate the credential if real.",
        detail,
    )


def add_gitleaks_check(report: Report) -> None:
    label = "gitleaks detect"
    if skip_if_disabled(report, label, "gitleaks"):
        return
    if report.context.commit_count == 0:
        report.checks.append(CheckRun(label, "skipped", "no commits in push range"))
        return
    # Only the commits being pushed: scanning the whole history of a large fork takes minutes and
    # can outlive the remote connection git keeps open while the hook runs.
    command = ["gitleaks", "detect", "--source", str(report.context.repo), f"--log-opts={report.context.push_range}"]
    cache_key = cache_entry_key("command", label, command)
    if tuple(command) in report.executed_commands:
        report.checks.append(CheckRun(label, "skipped", "same command already executed"))
        return
    report.executed_commands.add(tuple(command))
    if cached_check_run(report, cache_key, label):
        return

    with tempfile.TemporaryDirectory(prefix="pre-push-check-gitleaks-") as temp_dir:
        report_path = Path(temp_dir) / "gitleaks.json"
        report_command = [
            *command,
            "--report-format",
            "json",
            "--report-path",
            str(report_path),
        ]
        proc, elapsed = timed_call(f"command: {label}", lambda: run(report_command, report.context.repo))
        if proc.returncode == 0:
            check = CheckRun(label, "ok", duration_seconds=elapsed)
            report.checks.append(check)
            cache_check_run(report, cache_key, check)
            return

        leaks = load_gitleaks_findings(report_path)
        detail = f"leaks={len(leaks)}" if leaks else truncated(proc.stdout.strip())
        report.checks.append(CheckRun(label, "failed", detail, elapsed))
        for leak in leaks:
            report.findings.append(gitleaks_finding(leak))
        if leaks:
            return
        report.findings.append(
            Finding(
                "Blocker",
                "gitleaks-error",
                ".",
                f"`{label}` failed with exit code {proc.returncode}",
                "Inspect the verbose gitleaks output, remove any real secret, and rotate the credential if real.",
            )
        )


def add_skipped(report: Report, label: str, reason: str) -> None:
    report.checks.append(CheckRun(label, "skipped", reason))


def iter_text_files(repo: Path) -> Iterable[Path]:
    for name in tracked_files(repo):
        path = repo / name
        if not path.is_file():
            continue
        try:
            with path.open("rb") as fh:
                chunk = fh.read(8192)
            if b"\0" in chunk:
                continue
        except OSError:
            continue
        yield path


def scan_worktree(report: Report) -> None:
    secret_hits = 0
    conflict_hits = 0
    debug_hits = 0
    for path in iter_text_files(report.context.repo):
        rel = path.relative_to(report.context.repo).as_posix()
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for lineno, line in enumerate(lines, 1):
            location = f"{rel}:{lineno}"
            if SECRET_PATTERN.search(line):
                secret_hits += 1
                report.findings.append(
                    Finding("Blocker", "secret", location, "Possible secret in tracked file.", "Remove it and rotate the credential if real.", line.strip(), marked=mark_match(line.strip(), SECRET_PATTERN, extend=True))
                )
            if CONFLICT_PATTERN.search(line):
                conflict_hits += 1
                report.findings.append(
                    Finding("Blocker", "conflict", location, "Conflict marker remains.", "Resolve the merge conflict before pushing.", line.strip())
                )
            if path.suffix in DEBUG_EXTENSIONS and "pre-push-check: ignore-debug" not in line and DEBUG_PATTERN.search(line):
                debug_hits += 1
                report.findings.append(
                    Finding("Warning", "debug", location, "Possible debug remnant.", "Confirm it is intentional or remove it.", line.strip(), marked=mark_match(line.strip(), DEBUG_PATTERN))
                )
    report.checks.append(CheckRun("scan tracked files for secrets", "ok", f"hits={secret_hits}"))
    report.checks.append(CheckRun("scan tracked files for conflict markers", "ok", f"hits={conflict_hits}"))
    report.checks.append(CheckRun("scan tracked files for debug remnants", "ok", f"hits={debug_hits}"))


def scan_history(report: Report) -> None:
    if command_exists("gitleaks"):
        add_gitleaks_check(report)
        return

    pattern = SECRET_PATTERN.pattern
    proc = git(report.context.repo, ["log", report.context.push_range, "-G", pattern, "--oneline"])
    if proc.returncode == 0 and proc.stdout.strip():
        for line in proc.stdout.strip().splitlines()[:20]:
            report.findings.append(
                Finding("Blocker", "secret-history", "git history", f"Possible secret-like change in `{line}`.", "Inspect history and rotate credentials if real.")
            )
        report.checks.append(CheckRun("scan push history for secrets", "failed", "fallback git log -G found matches"))
    else:
        report.checks.append(CheckRun("scan push history for secrets", "ok", "fallback git log -G"))
    add_skipped(report, "gitleaks detect", "gitleaks is not installed")


def scan_git_metadata(report: Report) -> None:
    if report.context.status:
        # Use raw (unstripped) output: report.context.status has been .strip()-ed, which eats the
        # leading status-code column of the first line and misaligns the fixed-width slice below.
        raw_status = git(report.context.repo, ["status", "--short"]).stdout
        dirty_paths = ", ".join(
            line[3:].strip() for line in raw_status.splitlines() if len(line) > 3
        ) or "."
        report.findings.append(
            Finding("Note", "dirty-worktree", dirty_paths, "Working tree has uncommitted changes.", "Confirm they are intentionally excluded from this push.")
        )
    if not report.context.upstream:
        report.findings.append(
            Finding("Warning", "upstream", ".", "No upstream branch is configured.", "Confirm the first push target explicitly.")
        )

    log = git_output(report.context.repo, ["log", report.context.push_range, "--format=%h %s"])
    for line in log.splitlines():
        if re.search(r"\b(WIP|fixup!|squash!)\b", line, re.IGNORECASE):
            report.findings.append(
                Finding("Warning", "history", "git log", f"Unpolished commit subject: `{line}`.", "Squash or reword before publishing if unintended.")
            )
    report.checks.append(CheckRun("inspect git status and push range", "ok"))


def foreign_global_hooks(hooks_dir: Path) -> list[str]:
    """Hooks in our global hooks dir that we did not write (e.g. lefthook/husky installing into
    core.hooksPath). They run in every repository, and one may replace our pre-push hook."""
    if not hooks_dir.is_dir():
        return []
    names = []
    for path in sorted(hooks_dir.iterdir()):
        if path.is_file() and os.access(path, os.X_OK) and "." not in path.name:
            if HOOK_MARKER not in read_text_if_exists(path):
                names.append(path.name)
    return names


def scan_global_hooks(report: Report) -> None:
    hooks_dir = TOOL_DIR / "hooks"
    configured = git_output(report.context.repo, ["config", "--get", "core.hooksPath"])
    if not configured or Path(configured).expanduser().resolve() != hooks_dir.resolve():
        report.checks.append(CheckRun("inspect global hooks", "skipped", "core.hooksPath is not this tool's hooks dir"))
        return
    foreign = foreign_global_hooks(hooks_dir)
    for name in foreign:
        report.findings.append(
            Finding(
                "Warning",
                "global-hook",
                f"{hooks_dir.name}/{name}",
                f"Global hooks dir contains a `{name}` hook not written by pre-push-check; it runs in every repository.",
                "A hook manager (lefthook, husky, ...) probably installed into core.hooksPath. Remove it and "
                "keep that tool per-repository (see README), then re-run `--install-global-hook`.",
                name,
            )
        )
    report.checks.append(CheckRun("inspect global hooks", "ok", f"foreign={len(foreign)}"))


def scan_remote_publicity(report: Report) -> None:
    remotes = report.context.remotes
    if not remotes:
        report.findings.append(
            Finding("Warning", "remote", ".", "No Git remote is configured.", "Confirm the destination before first publication.")
        )
        report.checks.append(CheckRun("inspect remotes", "ok", "remotes=0"))
        return
    public_like = any(host in remotes for host in ("github.com", "gitlab.com", "bitbucket.org"))
    if public_like:
        report.findings.append(
            Finding("Note", "publication", "git remote", "Remote appears to be on a public hosting service.", "Confirm the repository visibility and data classification before pushing.")
        )
    report.checks.append(CheckRun("inspect remotes", "ok", f"public-hosting={str(public_like).lower()}"))


def scan_tracked_paths(report: Report) -> None:
    proc = git(report.context.repo, ["ls-files", "-s"])
    generated_hits = 0
    large_hits = 0
    for line in proc.stdout.splitlines():
        parts = line.split(maxsplit=3)
        if len(parts) != 4:
            continue
        object_id = parts[1]
        name = parts[3]
        path_parts = set(Path(name).parts)
        if path_parts & GENERATED_PARTS or name.endswith((".bak", ".orig", ".tmp", ".pyc")):
            generated_hits += 1
            report.findings.append(
                Finding("Warning", "generated", name, "Generated or temporary file is tracked.", "Remove it from Git or document why it is source.")
            )
        size_text = git_output(report.context.repo, ["cat-file", "-s", object_id])
        if size_text.isdigit() and int(size_text) > LARGE_FILE_BYTES:
            large_hits += 1
            report.findings.append(
                Finding("Warning", "large-file", name, f"Tracked file is larger than {LARGE_FILE_BYTES // 1024 // 1024} MiB.", "Use release assets or Git LFS if needed.")
            )
    report.checks.append(CheckRun("scan tracked paths for generated files", "ok", f"hits={generated_hits}"))
    report.checks.append(CheckRun("scan tracked paths for large files", "ok", f"hits={large_hits}"))


def scan_history_quality(report: Report) -> None:
    repo = report.context.repo
    authors = git_output(repo, ["log", report.context.push_range, "--format=%an <%ae>"])
    seen: set[str] = set()
    email_warnings = 0
    for line in authors.splitlines():
        if line in seen:
            continue
        seen.add(line)
        match = re.search(r"<([^>]+)>", line)
        if not match:
            continue
        email = match.group(1)
        domain = email.rsplit("@", 1)[-1].lower() if EMAIL_PATTERN.match(email) else ""
        if domain in PRIVATE_EMAIL_DOMAINS:
            email_warnings += 1
            report.findings.append(
                Finding("Warning", "author-email", "git log", f"Commit author uses a common personal email: `{line}`.", "Confirm this identity is intended for a public push.")
            )

    merge_commits = git_output(repo, ["log", report.context.push_range, "--merges", "--oneline"])
    merge_count = 0
    for line in merge_commits.splitlines():
        merge_count += 1
        report.findings.append(
            Finding("Warning", "history", "git log", f"Merge commit in push range: `{line}`.", "Confirm the branch history is intentionally unsquashed.")
        )

    report.checks.append(CheckRun("inspect commit authors", "ok", f"personal-email-warnings={email_warnings}"))
    report.checks.append(CheckRun("inspect merge commits", "ok", f"merge-commits={merge_count}"))


def scan_gitignore_coverage(report: Report) -> None:
    repo = report.context.repo
    gitignore = read_text_if_exists(repo / ".gitignore")
    ignored = [line.strip() for line in gitignore.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    expected = set(GITIGNORE_PATTERNS)
    files = tracked_files(repo)
    if not any((repo / "package.json").exists() or name.endswith((".js", ".ts", ".jsx", ".tsx")) for name in files):
        expected -= {"node_modules/", "dist/"}
    if not any((repo / name).exists() for name in ("pyproject.toml", "requirements.txt", "setup.py")):
        expected -= {"__pycache__/"}
    if not (repo / "Cargo.toml").exists():
        expected -= {"target/"}
    if not has_suffix(repo, DOTNET_PROJECT_EXTENSIONS):
        expected -= {"bin/", "obj/"}
    missing = sorted(pattern for pattern in expected if pattern not in ignored)
    if missing:
        shown = ", ".join(missing[:8])
        if len(missing) > 8:
            shown += ", ..."
        report.findings.append(
            Finding("Note", ".gitignore", ".gitignore", f"Common ignore patterns are missing: {shown}.", "Add patterns that fit this repository's stack.")
        )
    for name in files:
        if name.startswith(".env"):
            report.findings.append(
                Finding("Blocker", ".env", name, "An environment file is tracked.", "Remove it from Git and rotate any real credentials.")
            )
    report.checks.append(CheckRun("inspect .gitignore coverage", "ok", f"missing={len(missing)}"))


def scan_local_paths(report: Report) -> None:
    hits = 0
    for path in iter_text_files(report.context.repo):
        rel = path.relative_to(report.context.repo).as_posix()
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for lineno, line in enumerate(lines, 1):
            if LOCAL_PATH_PATTERN.search(line):
                hits += 1
                report.findings.append(
                    Finding("Warning", "local-path", f"{rel}:{lineno}", "Local absolute path appears in a tracked file.", "Replace it with a relative path or configuration.", line.strip(), marked=mark_match(line.strip(), LOCAL_PATH_PATTERN))
                )
    report.checks.append(CheckRun("scan tracked files for local paths", "ok", f"hits={hits}"))


def scan_history_file_shapes(report: Report) -> None:
    repo = report.context.repo
    changed = git_output(repo, ["diff", "--name-only", report.context.push_range]) if ".." in report.context.push_range else "\n".join(tracked_files(repo))
    generated = 0
    for name in changed.splitlines():
        if path_matches_any(name, GENERATED_PARTS) or name.endswith((".bak", ".orig", ".tmp", ".pyc")):
            generated += 1
            report.findings.append(
                Finding("Warning", "history-file", name, "Push range includes generated or temporary path.", "Remove generated artifacts unless they are intentionally versioned.")
            )
    report.checks.append(CheckRun("inspect pushed file paths", "ok", f"generated-or-temp={generated}"))




def package_json_scripts(repo: Path) -> dict[str, str]:
    path = repo / "package.json"
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    scripts = data.get("scripts", {})
    return scripts if isinstance(scripts, dict) else {}


def node_runner(repo: Path) -> tuple[str, list[str]]:
    if (repo / "pnpm-lock.yaml").exists():
        return "pnpm", ["pnpm", "run"]
    if (repo / "yarn.lock").exists():
        return "yarn", ["yarn"]
    if (repo / "bun.lockb").exists() or (repo / "bun.lock").exists():
        return "bun", ["bun", "run"]
    return "npm", ["npm", "run"]


def resolve_pytest_command(repo: Path, command: list[str] | None = None) -> list[str] | None:
    command = command or ["pytest"]
    if command and command[0] == "pytest":
        pytest = venv_executable(repo, "pytest")
        if pytest:
            return [str(pytest), *command[1:]]
        return command if command_exists("pytest") else None
    if len(command) >= 3 and command[1:3] == ["-m", "pytest"] and command[0] in {"python", "python3"}:
        python = venv_executable(repo, "python")
        if python:
            return [str(python), *command[1:]]
        return command if command_exists(command[0]) else None
    return command


def run_declared_node_checks(report: Report) -> None:
    repo = report.context.repo
    scripts = package_json_scripts(repo)
    if not scripts:
        return
    lockfiles = [name for name in NODE_LOCKFILES if (repo / name).is_file()]
    if not lockfiles and (repo / "deno.lock").is_file():
        binary, runner = "deno", ["deno", "task", "--frozen"]
        lockfiles.append("deno.lock")
    else:
        binary, runner = node_runner(repo)
    if not command_exists(binary):
        add_skipped(report, f"{binary} scripts", f"{binary} is not installed")
        return
    for name in DECLARED_COMMAND_TARGETS:
        if name in scripts:
            label = f"deno task {name}" if binary == "deno" else f"{binary} run {name}"
            add_command_check(report, label, [*runner, name], repo)
    if lockfiles:
        report.checks.append(CheckRun("inspect Node lockfile", "ok", ", ".join(lockfiles)))
    else:
        report.findings.append(Finding("Warning", "dependencies", "package.json", "Node project has no recognized lockfile.", "Commit a package manager lockfile before publishing."))
        report.checks.append(CheckRun("inspect Node lockfile", "failed", "no lockfile"))


def run_python_checks(report: Report) -> None:
    repo = report.context.repo
    if not any((repo / name).exists() for name in ("pyproject.toml", "requirements.txt", "setup.py")):
        return
    if command_exists("ruff"):
        add_command_check(report, "ruff format --check .", ["ruff", "format", "--check", "."], repo)
        add_command_check(report, "ruff check .", ["ruff", "check", "--output-format=concise", "."], repo)
    else:
        add_skipped(report, "ruff", "ruff is not installed")
    pytest_command = resolve_pytest_command(repo)
    if pytest_command:
        label = "pytest" if pytest_command[0] == "pytest" else display_path(repo, pytest_command[0])
        add_command_check(report, label, pytest_command, repo)
    else:
        add_skipped(report, "pytest", "pytest is not installed")


def run_go_checks(report: Report) -> None:
    repo = report.context.repo
    if not (repo / "go.mod").exists():
        return
    if not command_exists("go"):
        add_skipped(report, "go checks", "go is not installed")
        return
    if command_exists("gofmt"):
        go_files = [p.relative_to(repo).as_posix() for p in repo.rglob("*.go") if ".git" not in p.parts and "vendor" not in p.parts]
        if go_files:
            command = ["gofmt", "-l", *go_files]
            cache_key = cache_entry_key("command", "gofmt -l", command)
            if cached_check_run(report, cache_key, "gofmt -l"):
                proc = None
            else:
                proc, elapsed = timed_call("command: gofmt -l", lambda: run(command, repo))
            if proc is not None:
                status = "ok" if proc.returncode == 0 and not proc.stdout.strip() else "failed"
                check = CheckRun("gofmt -l", status, proc.stdout.strip(), elapsed)
                report.checks.append(check)
                cache_check_run(report, cache_key, check)
                if status == "failed":
                    unformatted = ", ".join(proc.stdout.split()) or "."
                    report.findings.append(Finding("Blocker", "format", unformatted, "Go files are not gofmt-formatted.", "Run gofmt before pushing."))
    add_command_check(report, "go vet ./...", ["go", "vet", "./..."], repo)
    add_command_check(report, "go test ./...", ["go", "test", "./..."], repo)


def run_rust_checks(report: Report) -> None:
    repo = report.context.repo
    if not (repo / "Cargo.toml").exists():
        return
    if not command_exists("cargo"):
        add_skipped(report, "cargo checks", "cargo is not installed")
        return
    add_command_check(report, "cargo fmt --check", ["cargo", "fmt", "--check"], repo)
    add_command_check(report, "cargo clippy -- -D warnings", ["cargo", "clippy", "--", "-D", "warnings"], repo)
    add_command_check(report, "cargo test", ["cargo", "test"], repo)


def safe_ci_command_from_line(line: str) -> list[str] | None:
    stripped = line.strip()
    if stripped.startswith("- "):
        stripped = stripped[2:].strip()
    if not stripped.startswith("run:"):
        return None
    command_text = stripped.removeprefix("run:").strip().strip('"\'')
    if not command_text or any(token in command_text for token in ("&&", "||", ";", "|", "$", "`", "<", ">")):
        return None
    try:
        parts = shlex.split(command_text)
    except ValueError:
        return None
    if not parts:
        return None
    safe_prefixes = (
        ("npm", "run", "lint"),
        ("npm", "run", "typecheck"),
        ("npm", "run", "check"),
        ("npm", "run", "build"),
        ("npm", "test"),
        ("pnpm", "run", "lint"),
        ("pnpm", "run", "typecheck"),
        ("pnpm", "run", "check"),
        ("pnpm", "run", "build"),
        ("pnpm", "test"),
        ("yarn", "lint"),
        ("yarn", "typecheck"),
        ("yarn", "check"),
        ("yarn", "build"),
        ("yarn", "test"),
        ("bun", "run", "lint"),
        ("bun", "run", "typecheck"),
        ("bun", "run", "check"),
        ("bun", "run", "build"),
        ("bun", "test"),
        ("pytest",),
        ("python", "-m", "pytest"),
        ("python3", "-m", "pytest"),
        ("go", "test", "./..."),
        ("go", "vet", "./..."),
        ("cargo", "fmt", "--check"),
        ("cargo", "clippy"),
        ("cargo", "test"),
        ("cargo", "build"),
        ("make", "lint"),
        ("make", "check"),
        ("make", "build"),
        ("make", "test"),
    )
    for prefix in safe_prefixes:
        if tuple(parts[: len(prefix)]) == prefix:
            return parts
    return None


def run_ci_declared_checks(report: Report, workflow_commands: list[list[str]]) -> None:
    repo = report.context.repo
    seen: set[tuple[str, ...]] = set()
    adopted = 0
    for command in workflow_commands:
        resolved_command = resolve_pytest_command(repo, command)
        if not resolved_command:
            add_skipped(report, f"CI declared: {' '.join(command)}", f"{command[0]} is not installed")
            continue
        key = tuple(resolved_command)
        if key in seen:
            continue
        seen.add(key)
        if not Path(resolved_command[0]).exists() and not command_exists(resolved_command[0]):
            add_skipped(report, f"CI declared: {' '.join(command)}", f"{resolved_command[0]} is not installed")
            continue
        adopted += 1
        add_command_check(report, f"CI declared: {' '.join(command)}", resolved_command, repo)
    report.checks.append(CheckRun("adopt CI declared commands", "ok", f"commands={adopted}"))


def scan_ci(report: Report) -> None:
    workflow_dir = report.context.repo / ".github" / "workflows"
    if not workflow_dir.exists():
        add_skipped(report, "inspect GitHub Actions", ".github/workflows does not exist")
        return
    workflow_commands: list[list[str]] = []
    for workflow in workflow_dir.glob("*.y*ml"):
        try:
            lines = workflow.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            location = f"{workflow.relative_to(report.context.repo).as_posix()}:{lineno}"
            if "pull_request_target" in stripped:
                report.findings.append(Finding("Warning", "ci", location, "`pull_request_target` is used.", "Confirm this is safe for untrusted PRs.", stripped))
            if re.search(r"uses:\s+[^@\s]+/[^@\s]+@v?\d+", stripped):
                report.findings.append(Finding("Warning", "ci", location, "Third-party action is pinned only by tag.", "Pin actions to commit SHA for stronger supply-chain safety.", stripped))
            if re.search(r"echo\s+.*secrets\.", stripped, re.IGNORECASE):
                report.findings.append(Finding("Blocker", "ci-secret", location, "Workflow may echo a secret.", "Do not print secrets in CI logs.", stripped))
            command = safe_ci_command_from_line(stripped)
            if command:
                workflow_commands.append(command)
    report.checks.append(CheckRun("inspect GitHub Actions", "ok"))
    run_ci_declared_checks(report, workflow_commands)
    if command_exists("gh"):
        proc, elapsed = timed_call(
            "command: gh run list --limit 5",
            lambda: run(["gh", "run", "list", "--limit", "5"], report.context.repo),
        )
        status = "ok" if proc.returncode == 0 else "skipped"
        detail = "recent runs available" if proc.returncode == 0 else "gh is installed but recent runs could not be queried"
        report.checks.append(CheckRun("inspect recent GitHub Actions runs", status, detail, elapsed))
    else:
        add_skipped(report, "inspect recent GitHub Actions runs", "gh is not installed")


def run_java_checks(report: Report) -> None:
    repo = report.context.repo
    if not has_file(repo, "pom.xml", "build.gradle", "build.gradle.kts"):
        return
    if (repo / "gradlew").exists():
        add_command_check(report, "./gradlew build", ["./gradlew", "build"], repo)
    elif (repo / "mvnw").exists():
        add_command_check(report, "./mvnw verify", ["./mvnw", "verify"], repo)
    elif command_exists("gradle") and has_file(repo, "build.gradle", "build.gradle.kts"):
        add_command_check(report, "gradle build", ["gradle", "build"], repo)
    elif command_exists("mvn") and has_file(repo, "pom.xml"):
        add_command_check(report, "mvn verify", ["mvn", "verify"], repo)
    else:
        add_skipped(report, "Java build", "no Gradle/Maven wrapper or system tool is available")


def run_dotnet_checks(report: Report) -> None:
    repo = report.context.repo
    projects = [
        Path(name) for name in tracked_files(repo)
        if Path(name).suffix in DOTNET_PROJECT_EXTENSIONS and (repo / name).is_file()
    ]
    if not projects:
        return
    if not command_exists("dotnet"):
        add_skipped(report, ".NET checks", "dotnet is not installed")
        return
    root_projects = [path for path in projects if path.parent == Path(".")]
    candidates = root_projects or projects
    solutions = [path for path in candidates if path.suffix in DOTNET_SOLUTION_EXTENSIONS]
    for path in solutions or candidates:
        target = f"./{path.as_posix()}"
        for subcommand, options in (("build", ["-warnaserror"]), ("test", [])):
            args = [subcommand, target, *options]
            if len(root_projects) == 1:
                # Existing skip rules use the original labels for a single root project.
                label = " ".join(["dotnet", subcommand, *options])
            else:
                label = " ".join(["dotnet", *args])
            add_command_check(report, label, ["dotnet", *args], repo)


def run_cpp_checks(report: Report) -> None:
    repo = report.context.repo
    if not (has_file(repo, "CMakeLists.txt", "Makefile", "makefile") or has_suffix(repo, {".c", ".cc", ".cpp", ".h", ".hpp"})):
        return
    if command_exists("cmake") and (repo / "build").exists():
        add_command_check(report, "cmake --build build", ["cmake", "--build", "build"], repo)


def run_ruby_checks(report: Report) -> None:
    repo = report.context.repo
    if not (has_file(repo, "Gemfile") or has_suffix(repo, {".rb"})):
        return
    if command_exists("ruby"):
        for name in tracked_files(repo):
            if name.endswith(".rb"):
                add_command_check(report, f"ruby -c {name}", ["ruby", "-c", name], repo)
    else:
        add_skipped(report, "ruby syntax", "ruby is not installed")
    if command_exists("bundle") and has_file(repo, "Gemfile"):
        if make_target_exists(repo, "test"):
            return
        add_command_check(report, "bundle exec rspec", ["bundle", "exec", "rspec"], repo, blocker=False)


def run_php_checks(report: Report) -> None:
    repo = report.context.repo
    if not (has_file(repo, "composer.json") or has_suffix(repo, {".php"})):
        return
    if command_exists("php"):
        for name in tracked_files(repo):
            if name.endswith(".php"):
                add_command_check(report, f"php -l {name}", ["php", "-l", name], repo)
    else:
        add_skipped(report, "php syntax", "php is not installed")
    if command_exists("composer") and has_file(repo, "composer.json"):
        add_command_check(report, "composer validate", ["composer", "validate", "--strict"], repo)


def run_shell_checks(report: Report) -> None:
    repo = report.context.repo
    shell_files = [name for name in tracked_files(repo) if Path(name).suffix in SHELL_EXTENSIONS]
    if not shell_files:
        return
    if command_exists("bash"):
        for name in shell_files:
            add_command_check(report, f"bash -n {name}", ["bash", "-n", name], repo)
    else:
        add_skipped(report, "shell syntax", "bash is not installed")
    if command_exists("shellcheck"):
        add_command_check(report, "shellcheck", ["shellcheck", "-f", "gcc", *shell_files], repo, blocker=False)
    else:
        add_skipped(report, "shellcheck", "shellcheck is not installed")


def run_powershell_checks(report: Report) -> None:
    repo = report.context.repo
    ps_files = [name for name in tracked_files(repo) if Path(name).suffix.lower() in POWERSHELL_EXTENSIONS]
    if not ps_files:
        return
    pwsh = "pwsh" if command_exists("pwsh") else "powershell" if command_exists("powershell") else ""
    if not pwsh:
        add_skipped(report, "PowerShell parser", "pwsh/powershell is not installed")
        return
    for name in ps_files:
        command = "$ErrorActionPreference='Stop'; [System.Management.Automation.Language.Parser]::ParseFile($args[0], [ref]$null, [ref]$errors) | Out-Null; if ($errors.Count) { $errors | ForEach-Object ToString; exit 1 }"
        add_command_check(report, f"PowerShell parse {name}", [pwsh, "-NoProfile", "-Command", command, name], repo)


def run_deno_checks(report: Report) -> None:
    repo = report.context.repo
    if not any((repo / name).is_file() for name in ("deno.json", "deno.jsonc")):
        return
    if not command_exists("deno"):
        add_skipped(report, "Deno checks", "deno is not installed")
        return
    add_command_check(report, "deno fmt --check", ["deno", "fmt", "--check", "--permit-no-files"], repo)
    add_command_check(report, "deno lint", ["deno", "lint", "--permit-no-files"], repo)
    add_command_check(report, "deno test", ["deno", "test", "--permit-no-files", "--frozen"], repo)


def run_swift_checks(report: Report) -> None:
    repo = report.context.repo
    if not (repo / "Package.swift").is_file():
        return
    if not command_exists("swift"):
        add_skipped(report, "SwiftPM checks", "swift is not installed")
        return
    if any((repo / "Tests").rglob("*.swift")):
        add_command_check(report, "swift test", ["swift", "test"], repo)
    else:
        add_command_check(report, "swift build", ["swift", "build"], repo)


FLUTTER_SDK_PATTERN = re.compile(
    r"""^ +(?:"sdk"|'sdk'|sdk):[ 	]+(?:"flutter"|'flutter'|flutter)[ 	]*(?:#.*)?$""",
    re.MULTILINE,
)


def run_dart_checks(report: Report) -> None:
    repo = report.context.repo
    pubspec = repo / "pubspec.yaml"
    if not pubspec.is_file():
        return
    # Recognize the conventional block-style SDK dependency and Flutter's top-level section.
    manifest = read_text_if_exists(pubspec)
    flutter = FLUTTER_SDK_PATTERN.search(manifest) or re.search(
        r"^flutter:[ 	]*(?:#.*)?$", manifest, re.MULTILINE
    )
    tool = "flutter" if flutter else "dart"
    if not command_exists(tool):
        add_skipped(report, f"{tool} checks", f"{tool} is not installed")
        return
    options = ["--no-pub"] if flutter else []
    add_command_check(report, f"{tool} analyze", [tool, "analyze", *options], repo)
    if any((repo / "test").rglob("*_test.dart")):
        add_command_check(report, f"{tool} test", [tool, "test", *options], repo)


def run_scala_checks(report: Report) -> None:
    repo = report.context.repo
    if not (repo / "build.sbt").is_file():
        return
    if not command_exists("sbt"):
        add_skipped(report, "sbt checks", "sbt is not installed")
        return
    add_command_check(report, "sbt test", ["sbt", "test"], repo)


def run_elixir_checks(report: Report) -> None:
    repo = report.context.repo
    if not (repo / "mix.exs").is_file():
        return
    if not command_exists("mix"):
        add_skipped(report, "Mix checks", "mix is not installed")
        return
    if (repo / ".formatter.exs").is_file():
        add_command_check(report, "mix format --check-formatted", ["mix", "format", "--check-formatted"], repo)
    add_command_check(report, "mix test", ["mix", "test"], repo)


def run_declared_make_just_checks(report: Report) -> None:
    repo = report.context.repo
    if command_exists("just") and ((repo / "justfile").exists() or (repo / "Justfile").exists()):
        for target in DECLARED_COMMAND_TARGETS:
            if just_recipe_exists(repo, target):
                add_command_check(report, f"just {target}", ["just", target], repo)
    elif (repo / "justfile").exists() or (repo / "Justfile").exists():
        add_skipped(report, "just recipes", "just is not installed")

    if (repo / "Makefile").exists() or (repo / "makefile").exists():
        if not command_exists("make"):
            add_skipped(report, "Makefile targets", "make is not installed")
            return
        for target in DECLARED_COMMAND_TARGETS:
            if make_target_exists(repo, target):
                add_command_check(report, f"make {target}", ["make", target], repo)




def run_stack_checks(report: Report) -> None:
    groups: list[tuple[str, Callable[[Report], None]]] = [
        ("make", run_declared_make_just_checks),
        ("node", run_declared_node_checks),
        ("deno", run_deno_checks),
        ("python", run_python_checks),
        ("go", run_go_checks),
        ("rust", run_rust_checks),
        ("java", run_java_checks),
        ("dotnet", run_dotnet_checks),
        ("cpp", run_cpp_checks),
        ("ruby", run_ruby_checks),
        ("php", run_php_checks),
        ("shell", run_shell_checks),
        ("powershell", run_powershell_checks),
        ("swift", run_swift_checks),
        ("dart", run_dart_checks),
        ("scala", run_scala_checks),
        ("elixir", run_elixir_checks),
    ]
    for name, func in groups:
        if skip_if_disabled(report, f"stack: {name}", name):
            continue
        func(report)


def make_report(repo: Path, target: PushTarget | None = None) -> Report:
    context, elapsed = timed_call("build repository context", lambda: build_context(repo, target))
    cache_key, cache_elapsed = timed_call("compute cache fingerprint", lambda: repo_state_cache_key(repo, context.push_range))
    check_cache = load_cache(repo, cache_key)
    report = Report(context, cache_key=cache_key, check_cache=check_cache, skip_rules=load_skip_rules(repo))
    report.checks.append(CheckRun("phase: build repository context", "ok", duration_seconds=elapsed))
    report.checks.append(CheckRun("phase: compute cache fingerprint", "ok", duration_seconds=cache_elapsed))
    add_phase_check(report, "inspect git metadata", lambda: scan_git_metadata(report))
    add_phase_check(report, "inspect global hooks", lambda: scan_global_hooks(report))
    add_phase_check(report, "inspect remotes", lambda: scan_remote_publicity(report))
    add_phase_check(report, "scan push history for secrets", lambda: scan_history(report))
    add_cacheable_clean_phase_check(report, "inspect history quality", lambda: scan_history_quality(report))
    add_cacheable_clean_phase_check(report, "inspect pushed file paths", lambda: scan_history_file_shapes(report))
    add_cacheable_clean_phase_check(report, "scan tracked file contents", lambda: scan_worktree(report))
    add_cacheable_clean_phase_check(report, "scan tracked files for local paths", lambda: scan_local_paths(report))
    add_cacheable_clean_phase_check(report, "scan tracked path metadata", lambda: scan_tracked_paths(report))
    add_cacheable_clean_phase_check(report, "inspect .gitignore coverage", lambda: scan_gitignore_coverage(report))
    add_phase_check(report, "inspect CI configuration", lambda: scan_ci(report))
    add_phase_check(report, "run stack-specific checks", lambda: run_stack_checks(report))
    return report


SEVERITY_ORDER = ("Blocker", "Warning", "Note")


def severity_rank(severity: str) -> int:
    return SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else len(SEVERITY_ORDER)


def sorted_by_severity(findings: list[Finding]) -> list[Finding]:
    """Most severe first; detection order is kept within a severity."""
    return sorted(findings, key=lambda f: severity_rank(f.severity))


def worst_severity(findings: list[Finding]) -> str | None:
    return min((f.severity for f in findings), key=severity_rank, default=None)


def severity_summary(findings: list[Finding], suppressed: int = 0) -> str:
    counts = [f"{name} {sum(f.severity == name for f in findings)}" for name in SEVERITY_ORDER]
    text = " / ".join(counts)
    return f"{text} (suppressed {suppressed})" if suppressed else text


def format_check_line(check: CheckRun) -> str:
    """One `Checks:` entry; multi-line command output is indented so the list stays readable."""
    duration = f" [{format_duration(check.duration_seconds)}]" if check.duration_seconds is not None else ""
    first, *rest = check.detail.splitlines() or [""]
    suffix = f" - {first}" if first else ""
    lines = [f"- {check.status}{duration}: {check.label}{suffix}"]
    lines.extend(f"    {line}" for line in rest)
    return "\n".join(lines)


def print_report(
    report: Report,
    suppressed: list[Finding] | None = None,
    added: int = 0,
    removed: int = 0,
) -> None:
    ctx = report.context
    verdict_color = {"Blocker": "1;31", "Warning": "1;33"}.get(worst_severity(report.findings), "1;32")
    print(style(report.verdict, verdict_color, sys.stdout))
    print(severity_summary(report.findings, len(suppressed or [])))
    print()
    print(f"repo: {ctx.repo}")
    print(f"branch: {ctx.branch}")
    print(f"upstream: {ctx.upstream or '(none)'}")
    print(f"push range: {ctx.push_range}")
    print(f"commits: {ctx.commit_count}")
    print(f"changed files in range: {ctx.changed_files}")
    print(f"working tree: {'dirty' if ctx.status else 'clean'}")
    print()
    if report.findings:
        print("| Severity | Kind | Location | Detail | Matched | Recommendation |")
        print("|---|---|---|---|---|---|")
        for finding in sorted_by_severity(report.findings):
            print(
                f"| {escape_table_cell(finding.severity)} | {escape_table_cell(finding.kind)} | `{escape_table_cell(finding.location)}` | "
                f"{escape_table_cell(finding.message)} | {escape_table_cell(finding.marked or finding.detail)} | {escape_table_cell(finding.recommendation)} |"
            )
    else:
        print("No findings.")
    print()
    print("Checks:")
    for check in report.checks:
        print(format_check_line(check))
    print()
    if added:
        print(
            f"note: {added} new finding(s) recorded in {IGNORE_FILE_NAME} (unchecked). "
            "Mark `[x]` there if you judge it a false positive to exclude it from future runs."
        )
    if removed:
        print(f"note: {removed} resolved finding(s) removed from {IGNORE_FILE_NAME} (no longer detected).")
    if suppressed:
        print(f"suppressed as false positive ({IGNORE_FILE_NAME}): {len(suppressed)}")
    if added or removed or suppressed:
        print(f"ignore file: {ignore_file_path(ctx.repo)}")
    print()
    # The outcome on stderr must come after the report even when stdout is a pipe.
    sys.stdout.flush()


def install_global_hook() -> int:
    runner = (TOOL_DIR / "pre-push-check").resolve()
    hooks_dir = TOOL_DIR / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook = hooks_dir / DEFAULT_HOOK
    hook.write_text(
        "#!/usr/bin/env sh\n"
        f"{HOOK_MARKER}\n"
        "set -eu\n"
        "repo=$(git rev-parse --show-toplevel 2>/dev/null || pwd)\n"
        f"exec {shlex.quote(str(runner))} --repo \"$repo\" --remote \"${{1:-}}\"\n",
        encoding="utf-8",
    )
    hook.chmod(0o755)
    proc = run(["git", "config", "--global", "core.hooksPath", str(hooks_dir)], TOOL_DIR)
    if proc.returncode != 0:
        print(proc.stdout, file=sys.stderr)
        return proc.returncode
    print(f"installed global pre-push hook: {hook}")
    return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="pre-push-check",
        description="Run a push preflight check for one Git repository (report-only).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "exit status:\n"
            "  0  no Blocker (Warnings and Notes do not stop the push)\n"
            "  1  at least one Blocker, an internal error, or not a Git repository\n"
            "\n"
            f"false positives and per-item skips: edit {IGNORE_FILE_NAME} in the repository root\n"
            "  mark a row [x] to suppress it; list globs under the skip-settings heading\n"
            "\n"
            "skipping all checks:\n"
            "  git config pre-push-check.skip true   per repository (forks)\n"
            "  PRE_PUSH_CHECK_SKIP=1 git push        once\n"
            "\n"
            "environment:\n"
            "  NO_COLOR  disable colored output"
        ),
    )
    parser.add_argument("--repo", type=Path, default=Path.cwd(), help="repository path; defaults to current directory")
    parser.add_argument("--install-global-hook", action="store_true", help="install this tool as the global pre-push hook")
    parser.add_argument("--skip", action="store_true", help="skip all checks for this run (exit 0)")
    parser.add_argument(
        "--remote",
        default="",
        help="remote being pushed to (pre-push hook mode); the pushed refs are then read from stdin",
    )
    return parser.parse_args(argv)


TRUTHY = {"1", "true", "yes", "on"}


def skip_reason(repo: Path, flag: bool, env: dict[str, str] | None = None) -> str | None:
    """Return why checks should be skipped (e.g. a fork of someone else's code), or None."""
    env = os.environ if env is None else env
    if flag:
        return "--skip"
    if env.get("PRE_PUSH_CHECK_SKIP", "").strip().lower() in TRUTHY:
        return "PRE_PUSH_CHECK_SKIP"
    proc = git(repo, ["config", "--type=bool", "--get", "pre-push-check.skip"])
    if proc.returncode == 0 and proc.stdout.strip() == "true":
        return "git config pre-push-check.skip"
    return None


def read_push_target(repo: Path, remote: str) -> tuple[PushTarget | None, bool]:
    """In hook mode, return (target, nothing_to_push). Outside hook mode, (None, False)."""
    if not remote or sys.stdin.isatty():
        return None, False
    targets = parse_push_lines(remote, sys.stdin.read())
    if not targets:
        return None, True
    current = git_output(repo, ["symbolic-ref", "-q", "HEAD"])
    return next((t for t in targets if t.local_ref == current), targets[0]), False


def print_outcome(findings: list[Finding], ignore_file: Path | None = None) -> int:
    """Say on stderr, as the last line, whether this hook stops the push and why."""
    blockers = [f for f in findings if f.severity == "Blocker"]
    if not blockers:
        message = "no Blocker; this check does not stop the push (exit 0)."
        print(f"pre-push-check: {style(message, '32', sys.stderr)}", file=sys.stderr)
        return 0
    message = f"PUSH BLOCKED by {len(blockers)} Blocker(s) (exit 1):"
    print(f"pre-push-check: {style(message, '1;31', sys.stderr)}", file=sys.stderr)
    for finding in blockers[:20]:
        print(f"  - [{finding.kind}] {finding.location}: {finding.message}", file=sys.stderr)
    if len(blockers) > 20:
        print(f"  ... and {len(blockers) - 20} more (see the table above)", file=sys.stderr)
    print(f"  Fix them, or mark false positives `[x]` in {ignore_file or IGNORE_FILE_NAME}.", file=sys.stderr)
    return 1


def main(argv: list[str]) -> int:
    try:
        return run_main(argv)
    except KeyboardInterrupt:
        raise
    except Exception as exc:  # an internal crash must not look like an unexplained push failure
        print(f"pre-push-check: PUSH BLOCKED by an internal error: {type(exc).__name__}: {exc}", file=sys.stderr)
        print("  To bypass once: PRE_PUSH_CHECK_SKIP=1 git push  (direct run: --skip)", file=sys.stderr)
        return 1


def run_main(argv: list[str]) -> int:
    started = time.perf_counter()
    args = parse_args(argv)
    if args.install_global_hook:
        return install_global_hook()

    repo = repo_root(args.repo.resolve())
    reason = skip_reason(repo, args.skip)
    if reason:
        print(f"pre-push-check: skipped for {repo} ({reason})", file=sys.stderr)
        return 0
    target, nothing_to_push = read_push_target(repo, args.remote)
    if nothing_to_push:
        print("pre-push-check: only branch deletions in this push; nothing to check (exit 0).", file=sys.stderr)
        return 0
    print_progress(f"started checks for {repo}")
    report = make_report(repo, target)
    dropped = [f for f in report.findings if report.skipped_by(f.kind)]
    if dropped:
        report.findings = [f for f in report.findings if not report.skipped_by(f.kind)]
        print_progress(f"dropped {len(dropped)} finding(s) disabled by {IGNORE_FILE_NAME}")
    report.findings = merge_findings(report.findings)
    lock = acquire_repo_lock(repo)
    try:
        (checked_map, added, removed), elapsed = timed_call(
            f"sync {IGNORE_FILE_NAME}",
            lambda: sync_ignore_file(repo, report.findings),
        )
        report.checks.append(CheckRun(f"phase: sync {IGNORE_FILE_NAME}", "ok", duration_seconds=elapsed))
        cleanup_legacy_cache(repo)
    finally:
        release_repo_lock(lock)
    suppressed = [f for f in report.findings if checked_map.get(finding_fingerprint(f))]
    report.findings = [f for f in report.findings if not checked_map.get(finding_fingerprint(f))]
    lock = acquire_repo_lock(repo)
    try:
        print_report(report, suppressed=suppressed, added=added, removed=removed)
        write_cache(repo, report.cache_key, report.next_check_cache)
    finally:
        release_repo_lock(lock)
    print_progress(f"finished checks ({format_duration(time.perf_counter() - started)})")
    return print_outcome(report.findings, ignore_file_path(repo))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
