import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import pre_push_check as ppc

STACK_CASES = [
    (
        "deno",
        {"deno.jsonc": "{}"},
        [
            ("deno", "fmt", "--check", "--permit-no-files"),
            ("deno", "lint", "--permit-no-files"),
            ("deno", "test", "--permit-no-files", "--frozen"),
        ],
    ),
    ("swift", {"Package.swift": ""}, [("swift", "build")]),
    (
        "swift",
        {"Package.swift": "", "Tests/ExampleTests/MyTests.swift": ""},
        [("swift", "test")],
    ),
    (
        "dart",
        {"pubspec.yaml": "name: example\n  # sdk: flutter\n"},
        [("dart", "analyze")],
    ),
    (
        "dart",
        {"pubspec.yaml": "name: example\n", "test/unit/math_test.dart": ""},
        [
            ("dart", "analyze"),
            ("dart", "test"),
        ],
    ),
    (
        "dart",
        {
            "pubspec.yaml": "dev_dependencies:\n  flutter_test:\n    sdk: 'flutter' # SDK\n",
            "test/widget_test.dart": "",
        },
        [("flutter", "analyze", "--no-pub"), ("flutter", "test", "--no-pub")],
    ),
    (
        "dart",
        {"pubspec.yaml": "flutter:\n  uses-material-design: true\n"},
        [
            ("flutter", "analyze", "--no-pub"),
        ],
    ),
    ("scala", {"build.sbt": ""}, [("sbt", "test")]),
    ("elixir", {"mix.exs": ""}, [("mix", "test")]),
    (
        "elixir",
        {"mix.exs": "", ".formatter.exs": ""},
        [
            ("mix", "format", "--check-formatted"),
            ("mix", "test"),
        ],
    ),
]


@pytest.fixture
def stack_repo(tmp_path, monkeypatch):
    monkeypatch.setattr(
        ppc,
        "tracked_files",
        lambda repo: [
            path.relative_to(repo).as_posix()
            for path in repo.rglob("*")
            if path.is_file()
        ],
    )
    return tmp_path


def run_stack(repo, monkeypatch, available, skip_rules=None, returncode=0):
    monkeypatch.setattr(ppc, "command_exists", available.__contains__)
    commands = []

    def run(command, cwd):
        assert cwd == repo
        commands.append(tuple(command))
        return subprocess.CompletedProcess(command, returncode, stdout="")

    monkeypatch.setattr(ppc, "run", run)
    context = ppc.Context(repo, "main", None, "", 0, 0, "", "")
    report = ppc.Report(context, skip_rules=skip_rules or [])
    ppc.run_stack_checks(report)
    return report, commands


@pytest.mark.parametrize(("group", "files", "commands"), STACK_CASES)
def test_stack_checks(stack_repo, monkeypatch, group, files, commands):
    for name, content in files.items():
        path = stack_repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    executable = commands[0][0]
    report, executed = run_stack(stack_repo, monkeypatch, {executable})
    assert executed == commands
    assert [check.status for check in report.checks] == ["ok"] * len(commands)

    report, executed = run_stack(stack_repo, monkeypatch, set())
    assert executed == []
    assert [(check.status, check.detail) for check in report.checks] == [
        ("skipped", f"{executable} is not installed")
    ]

    report, executed = run_stack(
        stack_repo, monkeypatch, {executable}, skip_rules=[group]
    )
    assert executed == []
    assert [(check.label, check.status) for check in report.checks] == [
        (f"stack: {group}", "skipped")
    ]


@pytest.mark.parametrize(
    "name", ["App.csproj", "App.fsproj", "App.vbproj", "App.sln", "App.slnx"]
)
def test_dotnet_project_types(stack_repo, monkeypatch, name):
    (stack_repo / name).touch()
    report, commands = run_stack(stack_repo, monkeypatch, {"dotnet"})
    assert commands == [
        ("dotnet", "build", f"./{name}", "-warnaserror"),
        ("dotnet", "test", f"./{name}"),
    ]
    assert [check.status for check in report.checks] == ["ok", "ok"]


def test_no_new_stack_runs_without_a_manifest(stack_repo, monkeypatch):
    (stack_repo / "main.ts").touch()
    (stack_repo / "main.dart").touch()
    tools = {"deno", "swift", "dart", "flutter", "sbt", "mix", "dotnet"}
    report, commands = run_stack(stack_repo, monkeypatch, tools)
    assert commands == []
    assert report.checks == []


def test_new_stack_command_failure_is_a_blocker(stack_repo, monkeypatch):
    (stack_repo / "build.sbt").touch()
    report, commands = run_stack(stack_repo, monkeypatch, {"sbt"}, returncode=1)
    assert commands == [("sbt", "test")]
    assert [(check.label, check.status) for check in report.checks] == [
        ("sbt test", "failed")
    ]
    assert [finding.severity for finding in report.findings] == ["Blocker"]


def test_dotnet_selects_nested_solution(stack_repo, monkeypatch):
    (stack_repo / "src").mkdir()
    (stack_repo / "src" / "App.fsproj").touch()
    (stack_repo / "src" / "App.slnx").touch()
    _, commands = run_stack(stack_repo, monkeypatch, {"dotnet"})
    assert commands == [
        ("dotnet", "build", "./src/App.slnx", "-warnaserror"),
        ("dotnet", "test", "./src/App.slnx"),
    ]


def test_dotnet_selects_root_solution_when_multiple_root_files_exist(
    stack_repo, monkeypatch
):
    (stack_repo / "App.slnx").touch()
    (stack_repo / "App.vbproj").touch()
    _, commands = run_stack(stack_repo, monkeypatch, {"dotnet"})
    assert commands == [
        ("dotnet", "build", "./App.slnx", "-warnaserror"),
        ("dotnet", "test", "./App.slnx"),
    ]


@pytest.mark.parametrize("npm_lockfile", [False, True])
def test_declared_scripts_choose_manager_from_lockfile(
    stack_repo, monkeypatch, npm_lockfile
):
    (stack_repo / "package.json").write_text('{"scripts":{"build":"echo build"}}')
    (stack_repo / "deno.lock").touch()
    if npm_lockfile:
        (stack_repo / "package-lock.json").touch()
    report, commands = run_stack(stack_repo, monkeypatch, {"npm", "deno"})
    assert commands == (
        [("npm", "run", "build")]
        if npm_lockfile
        else [("deno", "task", "--frozen", "build")]
    )
    assert all(check.status == "ok" for check in report.checks)
    assert report.findings == []


def test_dotnet_explicit_target_keeps_single_root_skip_labels(stack_repo, monkeypatch):
    (stack_repo / "App.fsproj").touch()
    report, commands = run_stack(
        stack_repo, monkeypatch, {"dotnet"}, skip_rules=["dotnet test"]
    )
    assert commands == [("dotnet", "build", "./App.fsproj", "-warnaserror")]
    assert [(check.label, check.status) for check in report.checks] == [
        ("dotnet build -warnaserror", "ok"),
        ("dotnet test", "skipped"),
    ]
