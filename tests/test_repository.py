"""The files of the repository the checks rely on, and the contract with berthkit."""

import ast
import hashlib
import json
import re
import tomllib
from pathlib import Path
from typing import Any

import pytest
from ruamel.yaml import YAML

from conftest import FakeRunner
from modcheck import agent
from modcheck.findings import ToolError
from modcheck.isolation import Result
from modcheck.state import WITH_DATA
from modcheck.tools import (
    CAPABILITIES,
    OPA_VERSION,
    PROVIDERS_LOCK,
    ROOT,
    TFLINT_CONFIG,
    check_opa,
    lock_blocks,
)

BUILTINS = ROOT / "tests" / "data" / f"rego-builtins-opa-{OPA_VERSION}.txt"
# Functions that read files, the network, the environment or the clock, or are random.
NEVER = r"http\.send|net\..*|opa\.runtime|rand\..*|uuid\..*|time\.now_ns|json\.match_schema"
NEVER += r"|parse_config.*|parse_combined_config_files"


def test_the_names_modcheck_takes_from_berthkit() -> None:
    assert agent.TYPE_MODES == ("managed", "data", "ephemeral")
    assert agent.forbidden_reason("data", "http") and agent.forbidden_reason("managed", "x") is None
    assert re.fullmatch(agent.SCALEWAY_ACCESS_KEY, "SCW" + "A" * 17)
    assert set(agent.ARCHIVES) | {"checkov"} <= set(agent.load_lock().tools)
    assert agent.current_platform() in agent.load_lock().tools["tofu"].platforms  # type: ignore[operator]


def test_the_bucket_module_has_a_type_with_data_and_the_template_none() -> None:
    def managed(key: str) -> set[str]:
        text = (ROOT / key / "types.yaml").read_text(encoding="utf-8")
        return set(YAML(typ="safe", pure=True).load(text)["managed"])

    assert WITH_DATA and WITH_DATA & managed("aws/s3-bucket")
    assert not WITH_DATA & managed("aws/module-template")  # so no MODULE-STATE finding


def test_a_missing_tool_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(ToolError, match="not found"):
        agent.verified_tools(tmp_path, tmp_path)


def test_the_tflint_ruleset_is_the_version_of_the_lock() -> None:
    version = agent.load_lock().tools["tflint-ruleset-aws"].version
    text = TFLINT_CONFIG.read_text(encoding="utf-8")
    assert re.search(rf'plugin "aws" \{{\n  enabled = true\n  version = "{version}"\n', text)
    assert 'preset  = "all"' in text


def test_the_provider_lock_is_exact_and_from_the_registry() -> None:
    text = PROVIDERS_LOCK.read_text(encoding="utf-8")
    # The reviewed list (W15 of Z1.4.1c): a provider with AWS policies under another prefix
    # (awscc) joins only with its types in iam.POLICY_ATTRIBUTES and code that reads them.
    assert re.findall(r'^provider "(.+)" \{', text, re.MULTILINE) == [
        "registry.opentofu.org/hashicorp/aws"
    ]
    assert '  version     = "6.74.0"\n' in text
    # tofu providers lock with OPENTOFU_ENFORCE_GPG_VALIDATION=true: one h1: for each of the
    # four platforms, and the zh: sums of the signed SHA256SUMS (the comment of the file).
    for block in lock_blocks(text).values():
        assert block.count('"h1:') == 4 and block.count('"zh:') == 15
    tofu = text[text.index("# This file is maintained automatically") :]
    digest = hashlib.sha256(tofu.encode()).hexdigest()
    assert f"(sha256 {digest})" in text.replace("\n# ", " ")


def test_the_conventions_name_the_four_platforms_of_the_lock() -> None:
    platforms = re.findall(r"-platform=(\w+)", PROVIDERS_LOCK.read_text(encoding="utf-8"))
    text = (ROOT / "docs" / "conventions.md").read_text(encoding="utf-8")
    assert len(platforms) == 4 and all(f"`{platform}`" in text for platform in platforms)


def test_the_rego_functions_are_the_reviewed_allow_list() -> None:
    data: dict[str, Any] = json.loads(CAPABILITIES.read_text(encoding="utf-8"))
    names = sorted(builtin["name"] for builtin in data["builtins"])
    assert names == BUILTINS.read_text(encoding="utf-8").split()
    assert not [name for name in names if re.fullmatch(NEVER, name)]
    assert data["allow_net"] == [] and "rego_v1" in data["features"]
    assert "json.verify_schema" in names and "sprintf" in names


@pytest.mark.parametrize("out", ["Conftest: 0.71.1\nOPA: 1.22.0\n", "Conftest: 0.71.1\n"])
def test_another_opa_is_an_error(tmp_path: Path, out: str) -> None:
    runner = FakeRunner(lambda argv, cwd: Result(0, out, ""))
    with pytest.raises(ToolError, match=r"policy-capabilities\.json is for OPA 1\.21\.1$"):
        check_opa(runner, ["conftest"], tmp_path)


# Every way to start a process; only isolation.py may (plan WP1), and package_check.py of
# release.yml, which runs git (the tests of package_check.py run git through it).
STARTS = r"subprocess|pty|multiprocessing|asyncio\.create_subprocess_\w+"
STARTS += r"|os\.(system|popen|startfile|spawn\w*|exec\w*|posix_spawn\w*|fork\w*)"


def test_processes_start_only_in_isolation() -> None:
    users = set()
    scripts = sorted((ROOT / ".github" / "scripts").glob("*.py"))
    for path in (
        sorted((ROOT / "src").rglob("*.py")) + sorted((ROOT / "tests").glob("*.py")) + scripts
    ):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else []
            if isinstance(node, ast.ImportFrom):
                names = [node.module or "", *(f"{node.module}.{a.name}" for a in node.names)]
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                names = [f"{node.value.id}.{node.attr}"]
            if any(re.fullmatch(STARTS, name) for name in names):
                users.add(path.relative_to(ROOT).as_posix())
    assert users == {"src/modcheck/isolation.py", ".github/scripts/package_check.py"}


GITLEAKS: dict[str, Any] = {
    "extend": {"useDefault": True},
    "rules": [
        {
            "id": "scaleway-access-key",
            "description": "Scaleway access key (SCW and 17 characters)",
            "regex": "\\b(" + agent.SCALEWAY_ACCESS_KEY + ")\\b",
            "keywords": ["scw"],
        }
    ],
}


def test_gitleaks_has_the_rules_of_berthkit() -> None:
    with (ROOT / ".gitleaks.toml").open("rb") as file:
        assert tomllib.load(file) == GITLEAKS
    key = "SC" + "W" + "R4T6Y8U2I9O3P5A7K"  # built at run time, never written whole
    rule = re.compile(GITLEAKS["rules"][0]["regex"], re.ASCII)
    assert rule.search(f"key {key},") and not rule.search(f"x{key}") and not rule.search(key[:-1])


def test_no_key_shaped_string_in_the_repository() -> None:
    skip = {".git", ".venv", ".mypy_cache", ".ruff_cache", ".pytest_cache", "__pycache__"}
    texts = [
        path
        for path in ROOT.rglob("*")
        if path.is_file()
        and not skip & set(path.relative_to(ROOT).parts)
        and path.suffix not in {".lock"}
        and path.name != "uv.lock"
    ]
    found = [
        p.relative_to(ROOT).as_posix()
        for p in texts
        if agent.scan_text(p.read_text(encoding="utf-8"))
    ]
    assert found == []
