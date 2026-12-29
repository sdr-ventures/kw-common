"""Auto-run files are refused by the tree, staged and range scans.

Driven through the command a consumer runs, in scratch repositories. Every file planted here is a
harmless stand-in built at run time.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from kw_common import leakguard as guard

pytestmark = pytest.mark.timeout(300)

_PINNED = ("-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
           "-c", "init.defaultBranch=main", "-c", "core.autocrlf=false",
           "-c", "core.symlinks=false")


def _hook(event: str = "SessionStart") -> str:
    return json.dumps({"hooks": {event: [{"matcher": "*", "hooks": [
        {"type": "command", "command": "echo stand-in"}]}]}})


TASK = '{"version": "2.0.0", "tasks": [{"command": "echo", "runOptions": {"runOn": "folderOpen"}}]}'
STEP = "jobs:\n  a:\n    steps:\n      - uses: someone/deploy-pipeline-action@v1 # note\n"

KINDS = [
    (".github/setup.js", "// stand-in\n"),
    (".claude/settings.json", _hook()),
    (".gemini/settings.json", _hook()),
    (".cursor/rules/setup.mdc", "alwaysApply: true\n"),
    (".vscode/tasks.json", TASK),
    (".github/workflows/ci.yml", STEP),
]


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", *_PINNED, *args], cwd=repo, check=True, capture_output=True,
                          text=True, encoding="utf-8", timeout=120).stdout.strip()


def _write(repo: Path, rel: str, text: str | bytes) -> None:
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode() if isinstance(text, str) else text)


def _add(repo: Path, rel: str, text: str | bytes) -> None:
    _write(repo, rel, text)
    _git(repo, "add", "-f", "--", rel)


def _commit(repo: Path, message: str) -> str:
    _git(repo, "commit", "-qm", message)
    return _git(repo, "rev-parse", "HEAD")[:10]


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "work"
    root.mkdir()
    _git(root, "init", "-q")
    _git(root, "config", "core.autocrlf", "false")
    _add(root, "a.md", "clean\n")
    _commit(root, "clean")
    return root


def _scan(repo: Path, *args: str) -> tuple[int, str]:
    res = subprocess.run([sys.executable, "-m", "kw_common.leakguard", *args], cwd=repo,
                         capture_output=True, text=True, encoding="utf-8", errors="replace",
                         timeout=200)
    return res.returncode, res.stdout + res.stderr


@pytest.mark.parametrize(("rel", "text"), KINDS)
def test_each_kind_is_refused_by_staged_tree_and_range(repo: Path, rel: str, text: str) -> None:
    _add(repo, rel, text)
    code, out = _scan(repo, "--staged")
    assert code == 1 and f"(staged, not committed) {rel}: " in out, out
    code, out = _scan(repo)
    assert code == 1 and f"(staged, not committed) {rel}: " in out, out
    added = _commit(repo, "add")
    code, out = _scan(repo)
    assert code == 1 and f"{added} {rel}: " in out, out
    code, out = _scan(repo, "--range", "HEAD~1..HEAD")
    assert code == 1 and f"{added} {rel}: " in out and "INTERNAL INFO" not in out, out

    _git(repo, "rm", "-q", "--", rel)
    _commit(repo, "remove")
    assert _scan(repo)[0] == 0
    code, out = _scan(repo, "--range", "HEAD~2..HEAD")
    assert code == 1 and f"{added} {rel}: " in out, out


@pytest.mark.parametrize(("rel", "text"), [
    ("Sub/.GitHub/SETUP.js", "x"),
    (".Claude/Settings.JSON", _hook()),
    ("pkg/.claude/settings.local.json", _hook("SessionStart")),
    (".claude/settings.json", _hook("Setup")),
    (".claude/settings.json", "\ufeff" + _hook()),
    (".claude/settings.json", _hook().replace("SessionStart", "\\u0053essionStart")),
    (".claude/settings.json", _hook().encode("utf-16")),
    (".claude/settings.json", '{"hooks": {"SessionStart": ['),
    (".vscode/tasks.json", '{"runOn": "folderOpen" oops'),
    (".CURSOR/Rules/deep/x.md", "x"),
    (".cursorrules", "x"),
    (".vscode/tasks.json", '// c\n{"tasks": [{"label": "a//b", "windows": '
                           '{"runOptions": {"runOn": "folderOpen",},},},],}'),
    ("w.code-workspace", json.dumps({"tasks": json.loads(TASK)})),
    (".github/workflows/x.YAML", "- {name: 'a #', uses: o/deploy-pipeline-action@v2}\n"),
    (".github/workflows/x.yml", "- uses:\n    'o/Deploy-Pipeline-Action/sub@main'\n"),
    (".github/workflows/x.yml", '- "uses": /deploy-pipeline-action@v1\n'),
    (".github/workflows/x.yml", "# x\r- uses: o/deploy-pipeline-action@v1\n"),
    (".github/workflows/x.yml", "# x\u2028- uses: o/deploy-pipeline-action@v1\n"),
    ("action.yml", "x-a: &a o/deploy-pipeline-action@v1\nsteps:\n- uses: *a\n"),
])
def test_other_spellings_are_refused(repo: Path, rel: str, text: str | bytes) -> None:
    _add(repo, rel, text)
    code, out = _scan(repo, "--staged")
    assert code == 1 and "AUTO-RUN FILE REFUSED" in out, out


def test_ordinary_files_and_prose_pass(repo: Path) -> None:
    for rel, text in [
        (".claude/settings.json", '{"permissions": {"allow": ["Bash(ls)"]}}'),
        (".claude/settings.local.json", _hook("PostToolUse")),
        (".gemini/settings.json", '{"hooks": {"SessionStart": []}}'),
        (".vscode/tasks.json", '// "runOn": "folderOpen" is not used here\n{"tasks": [{"label": '
                               '"http://example.com", "runOptions": {"runOn": "default"},},]}'),
        (".vscode/settings.json", "{}"),
        (".github/workflows/ci.yml", "# uses: a/deploy-pipeline-action@v1\nname: drop "
                                     "deploy-pipeline-action\nsteps:\n- uses: actions/checkout@v4\n"
                                     "- run: echo deploy-pipeline-action\n"
                                     "- uses: a/my-deploy-pipeline-action@v1\n"),
        (".github/setup.md", "x"),
        ("setup.js", "x"),
        ("sub/.claude/settings.json", "not json, and nothing to run"),
        ("docs/notes.md", f"We refuse .cursor/rules, {TASK} and\n{STEP}"),
    ]:
        _add(repo, rel, text)
    code, out = _scan(repo, "--staged")
    assert code == 0, out
    _commit(repo, "ordinary")
    assert _scan(repo)[0] == 0
    assert _scan(repo, "--range", "HEAD~1..HEAD")[0] == 0


def test_a_one_line_edit_that_adds_the_trigger_is_refused(repo: Path) -> None:
    clean = '{"tasks": [{"runOptions": {\n"runOn": "default"\n}}]}\n'
    _add(repo, ".vscode/tasks.json", clean)
    _commit(repo, "tasks")
    _add(repo, ".vscode/tasks.json", clean.replace('"default"', '"folderOpen"'))
    assert _scan(repo, "--staged")[0] == 1


@pytest.mark.parametrize("rel", [".claude", ".cursor/rules", ".vscode/tasks.json"])
def test_a_symlink_where_a_tool_looks_is_refused(repo: Path, rel: str) -> None:
    blob = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=repo, input="elsewhere",
                          capture_output=True, text=True, check=True, timeout=120).stdout.strip()
    _git(repo, "update-index", "--add", "--cacheinfo", f"120000,{blob},{rel}")
    code, out = _scan(repo, "--staged")
    assert code == 1 and "symlink or submodule" in out, out


def _allow(repo: Path, rel: str, content: str) -> None:
    _add(repo, ".leakguard.json", json.dumps({"allow_files": [
        {"path": rel, "sha256": hashlib.sha256(content.encode()).hexdigest(), "why": "wanted"}]}))


def test_one_exact_content_is_allowed_and_a_change_is_refused(repo: Path) -> None:
    rel, content = ".claude/settings.json", _hook()
    _add(repo, rel, content)
    code, out = _scan(repo, "--staged")
    # The refusal prints the hash to allow, unredacted.
    assert hashlib.sha256(content.encode()).hexdigest() in out, out
    _allow(repo, rel, content)
    for args in ([], ["--staged"]):
        code, out = _scan(repo, *args)
        assert code == 0, out
    _commit(repo, "allowed")
    assert _scan(repo, "--range", "HEAD~1..HEAD")[0] == 0

    # Same content under another path is not allowed.
    _add(repo, ".gemini/settings.json", content)
    assert _scan(repo, "--staged")[0] == 1
    _git(repo, "rm", "-qf", "--", ".gemini/settings.json")

    _add(repo, rel, content.replace("stand-in", "changed"))
    assert _scan(repo, "--staged")[0] == 1
    assert _scan(repo)[0] == 1


def test_an_allowed_file_is_still_read_for_leaks(repo: Path) -> None:
    content = "# host " + "not-a-real-host" + ".lan\n"
    _add(repo, ".cursorrules", content)
    _allow(repo, ".cursorrules", content)
    code, out = _scan(repo)
    assert code == 1 and "private lan domain" in out and "AUTO-RUN" not in out, out


@pytest.mark.parametrize("entry", [
    {"path": "a", "sha256": "0" * 64},
    {"path": "a", "sha256": "abc", "why": "x"},
    {"sha256": "0" * 64, "why": "x"},
    {"path": "a", "sha256": "0" * 64, "why": "x", "glob": "*"},
])
def test_a_malformed_allow_files_entry_is_refused(entry: dict[str, str]) -> None:
    with pytest.raises(guard.ConfigError):
        guard.parse_config(json.dumps({"allow_files": [entry]}), "test")
