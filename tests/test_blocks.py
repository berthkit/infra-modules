import json
from pathlib import Path
from typing import Any

import pytest

from conftest import TOOLS, FakeRunner
from modcheck.blocks import ParseFailed, block_findings, parse
from modcheck.findings import ToolError
from modcheck.isolation import Result

# Every block of the allow list, in the shape of conftest parse --parser hcl2.
ALLOWED: dict[str, Any] = {
    "terraform": [{"required_version": ">= 1.13.0", "required_providers": [{"aws": {}}]}],
    "variable": {"name": [{"type": "${string}", "description": "x"}]},
    "output": {"o": [{"value": "${var.name}"}]},
    "locals": [{"x": 1}],
    "resource": {"aws_s3_bucket": {"this": [{"dynamic": {"tag": [{"content": [{}]}]}}]}},
    "data": {"aws_partition": {"p": [{}]}},
    "check": {"c": [{"assert": [{"condition": True}]}]},
    "moved": [{"from": "${a}", "to": "${b}"}],
    "removed": [{"from": "${a}", "lifecycle": [{"destroy": False}]}],
}
PROVISIONER = {"provisioner": {"local-exec": [{"command": "x", "when": "${destroy}"}]}}
BAD: dict[str, dict[str, Any]] = {
    "encryption": {"terraform": [{"encryption": [{"key_provider": {"external": {"x": [{}]}}}]}]},
    "backend": {"terraform": [{"backend": {"s3": [{}]}}]},
    "cloud": {"terraform": [{"cloud": [{}]}]},
    "experiments": {"terraform": [{"experiments": []}]},
    "provider": {"provider": {"aws": [{"region": "x"}]}},
    "module": {"module": {"m": [{"source": "git::https://example.com/m"}]}},
    "import": {"import": [{"to": "${a.b}", "id": "x"}]},
    "ephemeral": {"ephemeral": {"aws_x": {"y": [{}]}}},
    "unknown block": {"mystery": [{}]},
    "top-level argument": {"foo": 1},
    "in resource": {"resource": {"t": {"n": [PROVISIONER]}}},
    "in removed": {"removed": [{"from": "${a}", **PROVISIONER}]},
    "in dynamic": {"resource": {"t": {"n": [{"dynamic": {"d": [{"content": [PROVISIONER]}]}}]}}},
    "connection": {"resource": {"t": {"n": [{"connection": [{"host": "x"}]}]}}},
    "terraform not a block": {"terraform": ["x"]},
}


def test_every_allowed_block_passes() -> None:
    assert block_findings("aws/m1", {"main.tf": ALLOWED}) == []


@pytest.mark.parametrize("case", sorted(BAD))
def test_anything_else_fails(case: str) -> None:
    findings = block_findings("aws/m1", {"main.tf": {**ALLOWED, **BAD[case]}})
    assert [(f.code, f.path) for f in findings] == [("MODULE-BLOCK-001", "main.tf")]
    line = findings[0].line()
    assert " is not allowed" in line
    assert line.endswith(". Use only the blocks of the allow list (docs/conventions.md, Blocks).")


def test_parse_reads_exactly_the_given_files(tmp_path: Path) -> None:
    runner = FakeRunner()
    files = ["main.tf", "tests/plan.tftest.hcl"]
    assert sorted(parse(runner, TOOLS["conftest"], tmp_path, files)) == files
    assert parse(runner, TOOLS["conftest"], tmp_path, ["main.tf"]) == {"main.tf": {}}
    assert runner.calls[0][0][-len(files) :] == files
    assert {cwd for _, cwd in runner.calls} == {tmp_path}


TWO = ["main.tf", "b.tf"]


@pytest.mark.parametrize(
    "result",
    [
        Result(1, "", "Unclosed configuration block"),
        Result(0, json.dumps({"main.tf": {}}), ""),
        Result(0, json.dumps({"main.tf": {}, "b.tf": {}, "c.tf": {}}), ""),
        Result(0, json.dumps({"main.tf": {}, "b.tf": []}), ""),
    ],
)
def test_a_file_without_a_result_is_a_finding(tmp_path: Path, result: Result) -> None:
    with pytest.raises(ParseFailed):
        parse(FakeRunner(lambda argv, cwd: result), TOOLS["conftest"], tmp_path, TWO)
    with pytest.raises(ToolError):
        parse(FakeRunner(lambda argv, cwd: Result(0, "no json", "")), ["c"], tmp_path, TWO)
