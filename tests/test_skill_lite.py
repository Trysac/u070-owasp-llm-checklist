"""Tests for the bundled agent skill under skill/owasp-llm-checklist."""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path
from types import ModuleType

from owasp_llm_checklist import RULES, scan

SKILL_DIR = Path(__file__).resolve().parents[1] / "skill" / "owasp-llm-checklist"
SCRIPT = SKILL_DIR / "scripts" / "scan.py"
SAMPLE = "\n".join(
    [
        "result = eval(completion)",
        "subprocess.run(cmd, shell=True)",
        'prompt = f"Answer {user_input}"',
        "key = 'sk-ant-' + 'x'",
        "key = 'sk-test-FAKE-0000000000000000'",  # obvious fake key, not a credential
        "client.messages.create(model='m')",
        "client.messages.create(model='m', max_tokens=5)",
        "x = torch.load(path)",
        "x = torch.load(path, weights_only=True)",
        "AutoModel.from_pretrained(name, trust_remote_code=True)",
        "    return system_prompt",
        "cfg = dict(auto_approve=True)",
        "store = load(allow_dangerous_deserialization=True)",
        "result = eval(completion)  # owasp-llm: ignore P01",
        "",
    ]
)


def _load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("skill_scan", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_skill_frontmatter_is_valid() -> None:
    text = (SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")
    match = re.match(r"---\n(.*?)\n---\n", text, re.DOTALL)
    assert match is not None
    fields = dict(line.split(": ", 1) for line in match.group(1).splitlines())
    assert fields["name"] == SKILL_DIR.name
    assert 0 < len(fields["description"]) <= 250


def test_skill_patterns_match_the_package_rules() -> None:
    module = _load_script()
    package = {rule.id: (rule.risk_id, rule.pattern) for rule in RULES if rule.kind == "pattern"}
    bundled = {rule[0]: (rule[1], rule[3]) for rule in module.RULES}
    assert bundled == package


def test_skill_script_reports_the_same_findings_as_the_package(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(SAMPLE, encoding="utf-8")
    expected = [(f.rule_id, f.path, f.line) for f in scan(tmp_path).findings]
    out = subprocess.run(
        [sys.executable, str(SCRIPT), str(tmp_path), "--format", "json"],
        capture_output=True,
        text=True,
        check=True,
    )
    payload = json.loads(out.stdout)
    got = [(f["rule_id"], f["path"], f["line"]) for f in payload["findings"]]
    assert got == expected
    assert {"P01", "P02", "P03", "P04", "P05", "P06", "P07", "P08", "P09", "P10"} <= {
        item[0] for item in got
    }
    assert payload["disclaimer"] == "Findings are hints, not proof."


def test_skill_script_masks_secrets_and_renders_markdown(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(SAMPLE, encoding="utf-8")
    out = subprocess.run(
        [sys.executable, str(SCRIPT), str(tmp_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert out.stdout.startswith("Findings are hints, not proof.")
    assert "0000000000000000" not in out.stdout
    assert "## LLM10:2025" in out.stdout


def test_skill_script_rejects_a_missing_directory(tmp_path: Path) -> None:
    done = subprocess.run(
        [sys.executable, str(SCRIPT), str(tmp_path / "missing")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 2
