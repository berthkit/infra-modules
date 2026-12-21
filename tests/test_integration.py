"""modcheck check with the pinned tools: needs --bin-dir and --cache (README.md, Development).

Hostile modules are written to tmp_path here. Their tests allow only the processes that
must run before the static checks reject them (conftest parse, conftest --version, and
for A9 tofu show); any other tool raises before it starts. The command in the encryption
fixture would only write a marker in tmp_path, and the Rego targets are a file in
tmp_path and the closed port.
"""

import json
import shutil
import sys
from collections.abc import Sequence
from pathlib import Path

import pytest

from conftest import write
from modcheck import agent, cli
from modcheck.isolation import Isolation, Result
from modcheck.tools import ROOT
from test_functions import NAMES

pytestmark = pytest.mark.tools
TEMPLATE = {
    f"aws/hostile/{p.relative_to(ROOT / 'aws/module-template').as_posix()}": p.read_text(
        encoding="utf-8"
    )
    for p in (ROOT / "aws/module-template").rglob("*")
    if p.is_file()
}
STATIC = {"conftest parse", "conftest --version"}


def run(tool_dirs: tuple[Path, Path], *args: str) -> int:
    bin_dir, cache = tool_dirs
    return cli.main(["check", "--bin-dir", str(bin_dir), "--cache", str(cache), *args])


@pytest.fixture
def guard(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Only the processes in allowed[0] may start."""
    allowed: list[str] = []

    class Guarded(Isolation):
        def run(self, argv: Sequence[str], cwd: Path, timeout: float) -> Result:
            step = f"{Path(argv[0]).stem} {argv[1]}"
            assert step in allowed, f"{step} must not run on this module"
            return super().run(argv, cwd, timeout)

    monkeypatch.setattr(cli, "Isolation", Guarded)
    return allowed


def test_the_module_template_passes(
    tool_dirs: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(tool_dirs, "aws/module-template") == 0
    out = capsys.readouterr().out
    assert "STEP aws/module-template: tofu test exit 0, 1/1 runs passed" in out
    assert out.count(" exit 0") == 6 and "modcheck: 1 modules, 0 findings, 0 errors" in out


def test_the_valid_bucket_fixture_passes(
    tool_dirs: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(tool_dirs, "--repo", str(ROOT / "tests" / "fixtures"), "aws/valid-bucket") == 0
    assert capsys.readouterr().out.count(" exit 0") == 7


def test_an_unpacked_package_without_git_passes(
    tool_dirs: tuple[Path, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # release.yml runs modcheck on the unpacked zip of git archive, which has no .git.
    shutil.copytree(ROOT / "aws/module-template", tmp_path / "aws/module-template")
    assert not (tmp_path / ".git").exists()
    assert run(tool_dirs, "--repo", str(tmp_path), "aws/module-template") == 0
    assert "modcheck: 1 modules, 0 findings, 0 errors" in capsys.readouterr().out


def encryption(marker: Path) -> str:
    command = f'["{Path(sys.executable).as_posix()}", "-c", "open(\'{marker.as_posix()}\', \'w\')"]'
    return (
        'terraform {\n  encryption {\n    key_provider "external" "x" {\n'
        f"      command = {command}\n    }}\n  }}\n}}\n"
    )


HOSTILE = {
    "encryption": ({"aws/hostile/versions.tf": "ENCRYPTION"}, "MODULE-BLOCK-001", STATIC),
    "five test files": (
        dict.fromkeys(["aws/hostile/a.tftest.hcl", "aws/hostile/a.tofutest.hcl"], 'run "a" {}\n')
        | dict.fromkeys(
            ["aws/hostile/tests/b.tofutest.hcl", "aws/hostile/tests/b.tftest.json"], "{}"
        ),
        "MODULE-FILES-001",
        {"conftest --version"},
    ),
    "tflint plugin and checkov config": (
        {"aws/hostile/.tflint.d/plugins/x": "x", "aws/hostile/.checkov.yaml": "x: 1\n"},
        "MODULE-FILES-001",
        {"conftest --version"},
    ),
    "apply": (
        {"aws/hostile/tests/plan.tftest.hcl": 'run "a" {\n  command = apply\n}\n'},
        "MODULE-TEST-002",
        STATIC,
    ),
    "remote state without its mock": (
        {
            "aws/hostile/main.tf": 'data "terraform_remote_state" "x" {\n  backend = "local"\n'
            '  config = {\n    path = "MARKER"\n  }\n}\n'
        },
        "MODULE-TEST-003",
        STATIC | {"tofu show"},
    ),
    "forbidden function": (
        {"aws/hostile/outputs.tf": 'output "x" {\n  value = core::file("MARKER")\n}\n'},
        "MODULE-FUNC-001",
        STATIC,
    ),
    "type outside its list": (
        {
            "aws/hostile/main.tf": 'data "aws_partition" "p" {}\n',
            "aws/hostile/tests/plan.tftest.hcl": 'mock_provider "aws" {}\n\n'
            + TEMPLATE["aws/hostile/tests/plan.tftest.hcl"],
        },
        "MODULE-TYPES-001",
        STATIC | {"tofu show"},
    ),
    "provider with a profile": (
        {
            "aws/hostile/tests/p.tftest.hcl": 'provider "aws" {\n  profile = "prod"\n}\n'
            'run "a" {\n  command = plan\n}\n'
        },
        "MODULE-TEST-003",
        STATIC,
    ),
}


@pytest.mark.parametrize("case", sorted(HOSTILE))
def test_a_hostile_module_fails_before_any_tool(
    tool_dirs: tuple[Path, Path],
    guard: list[str],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    case: str,
) -> None:
    files, code, allowed = HOSTILE[case]
    marker = tmp_path / "marker"
    text = {
        k: v.replace("ENCRYPTION", encryption(marker)).replace("MARKER", marker.as_posix())
        for k, v in files.items()
    }
    repo = write(tmp_path / "repo", TEMPLATE | text)
    guard.extend(allowed)
    assert run(tool_dirs, "--repo", str(repo)) == 2
    assert f"{code} aws/hostile" in capsys.readouterr().out
    assert not marker.exists() and not (repo / "aws/hostile/.terraform").exists()


def test_a_link_to_a_test_directory_fails(
    tool_dirs: tuple[Path, Path], guard: list[str], tmp_path: Path
) -> None:
    repo = write(tmp_path / "repo", TEMPLATE)
    outside = write(tmp_path / "outside", {"x.tftest.hcl": 'run "a" {\n  command = apply\n}\n'})
    try:
        (repo / "aws/hostile/tests/sub").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("this account cannot create symbolic links")
    guard.append("conftest --version")
    assert run(tool_dirs, "--repo", str(repo)) == 2


def test_rego_cannot_read_files_or_the_network(
    tool_dirs: tuple[Path, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    marker = (
        write(
            tmp_path / "outside",
            {"m.json": '{"type": "FAKE-PROBE-TYPE", "token": "FAKE-PROBE-TOKEN-0042"}'},
        )
        / "m.json"
    )
    uri = "file://" + ("/" if sys.platform == "win32" else "") + marker.as_posix()
    tests = {
        "file": f'parse_config_file("{marker.as_posix()}").token == "x"',
        "net": 'http.send({"method": "GET", "url": "http://127.0.0.1:1/x"}).status_code == 200',
        "schema": f'json.match_schema("1", {{"$ref": "{uri}"}})[0]',
    }
    rego = {
        f"aws/hostile/policy/{name}_test.rego": f"package main\n\ntest_{name} if {{\n\t{body}\n}}\n"
        for name, body in tests.items()
    }
    repo = write(tmp_path / "repo", TEMPLATE | rego)
    assert run(tool_dirs, "--repo", str(repo)) == 2
    out = capsys.readouterr().out
    assert (
        "STEP aws/hostile: conftest verify exit 1" in out and "MODULE-TOOL-001 aws/hostile" in out
    )
    for function in ("parse_config_file", "http.send", "json.match_schema"):
        assert f"undefined function {function}" in out
    assert "FAKE-PROBE" not in out and "PASS" not in out


def test_the_functions_of_the_pinned_opentofu_are_the_reviewed_list(
    tool_dirs: tuple[Path, Path], tmp_path: Path
) -> None:
    bin_dir, cache = tool_dirs
    tofu = agent.verified_tools(bin_dir, cache / "tflint-plugins")["tofu"]
    (tmp_path / "neutral").mkdir()
    argv = [*tofu, "metadata", "functions", "-json"]
    result = Isolation(tmp_path / "isolation", cache).run(argv, tmp_path / "neutral", 60.0)
    names = sorted(json.loads(result.stdout)["function_signatures"])
    assert names == NAMES.read_text(encoding="utf-8").split()
