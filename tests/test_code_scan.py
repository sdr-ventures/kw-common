"""The code-scan workflow's pins and its gate. No network."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WF = (ROOT / ".github" / "workflows" / "code-scan.yml").read_text(encoding="utf-8")
SCAN = ROOT / ".github" / "code-scan"

spec = importlib.util.spec_from_file_location("gate", SCAN / "gate.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def _r(category, impact, confidence):
    return {"extra": {"metadata": {"category": category, "impact": impact,
                                   "confidence": confidence}}}


def test_the_gate_fails_only_on_high_security_findings_of_real_confidence() -> None:
    high, notice = gate.classify([
        _r("security", "HIGH", "HIGH"), _r("security", "HIGH", "MEDIUM"),
        _r("security", "HIGH", "LOW"), _r("security", "MEDIUM", "HIGH"),
        _r("correctness", "HIGH", "HIGH"), {"extra": {}}])
    assert len(high) == 2 and len(notice) == 1


def test_every_pin_is_immutable() -> None:
    assert re.search(r"SEMGREP_RULES_SHA: [0-9a-f]{40}\b", WF)
    assert re.search(r'GITLEAKS_VERSION: "\d+\.\d+\.\d+"', WF)
    assert re.search(r"GITLEAKS_SHA256: [0-9a-f]{64}\b", WF)
    for line in WF.splitlines():
        if line.lstrip().startswith(("- uses:", "uses:")) and "./" not in line:
            assert re.search(r"@[0-9a-f]{40}\b", line), line


def test_semgrep_installs_from_a_hashed_lock_and_nothing_logs_a_secret() -> None:
    lock = (SCAN / "semgrep-requirements.txt").read_text(encoding="utf-8")
    assert "semgrep==" in lock and "--hash=sha256:" in lock
    assert "--require-hashes" in WF
    assert "--redact=100" in WF


def test_every_language_the_fleet_writes_is_scanned() -> None:
    for rules in ("python/*/security", "javascript/*/security", "typescript/*/security"):
        assert f'"$R"/{rules}' in WF


def test_no_acceptance_goes_without_a_reason() -> None:
    assert r"\bnosem(grep)?\b" in WF  # Semgrep honours the short word as well
    assert ".semgrepignore hides files" in WF
