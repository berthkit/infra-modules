import re
from pathlib import Path

import pytest

from conftest import write
from modcheck.agent import load_lock
from modcheck.functions import FORBIDDEN, text_findings
from modcheck.tools import ROOT

NAMES = ROOT / "tests" / "data" / f"opentofu-functions-{load_lock().tools['tofu'].version}.txt"
FORMS = [  # every way to write a call that validate accepts, and text that only looks like one
    'x = {f}("a")',
    'x = core::{f}("a")',
    'x = core /* c */ :: {f}("a")',
    'x = core # c\n  ::{f}("a")',
    'x = {f} /* c */ ("a")',
    'x = {f} /* a\n  b */ ("a")',
    'x = [{f}\n  ("a")]',
    'x = {f} # c\n  ("a")',
    'x = {f} // c\n  ("a")',
    'x = c ? "x" :{f}("a")',
    'x = {{ k:{f}("a") }}',
    "x = [for s in l :{f}(s)]",
    'x = -{f}("a")',
    'x = !{f}("a")',
    'x = <<EOT\n  ${{{f}("a")}}\nEOT',
    'x = "%{{ if {f}("a") != "" }}y%{{ endif }}"',
    'x = "${{~{f}("a")}}"',
    '# {f}("a") in a comment: a false hit, reworded',
    'x = "$${{{f}("a")}}"  # an escaped template: a false hit too',
]
PLACES = [  # every place of a test file that OpenTofu evaluates
    "variables {{\n  x = {f}(1)\n}}",
    'run "p" {{\n  variables {{\n    x = {f}(1)\n  }}\n}}',
    'run "p" {{\n  assert {{\n    error_message = {f}(1)\n  }}\n}}',
    'mock_provider "aws" {{\n  mock_resource "aws_x" {{\n    defaults = {{ a = {f}(1) }}\n  }}\n}}',
    'mock_provider "aws" {{\n  mock_data "aws_x" {{\n    defaults = {{ a = {f}(1) }}\n  }}\n}}',
    "override_resource {{\n  values = {{ a = {f}(1) }}\n}}",
    "override_data {{\n  values = {{ a = {f}(1) }}\n}}",
    'provider "aws" {{\n  region = "%{{ if {f}(1) != "" }}x%{{ endif }}"\n}}',
]
CLEAN = """x = jsonencode({ file = var.file, filename = "file", core = local.core })
y = provider::aws::arn_parse(var.arn) # profile ( templates )
z = c ? local.core : basename(path.module)
w = local.fileset_name
v = "${path.module}/${path.root}/${var.path}"
"""


def findings(tmp_path: Path, name: str, text: str) -> list[str]:
    return [f.line() for f in text_findings("aws/m1", write(tmp_path, {name: text}), [name])]


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("function", FORBIDDEN)
def test_a_forbidden_call_fails_in_any_form(tmp_path: Path, function: str, form: str) -> None:
    lines = findings(tmp_path, "main.tf", "a = 1\n" + form.format(f=function) + "\n")
    assert lines and all(re.match(r"MODULE-FUNC-001 aws/m1/main\.tf:[23]: ", s) for s in lines)
    assert lines[0].endswith(
        " reads files or paths of the host, or is a core:: call. Build the value from inputs;"
        " do not write these names before (, nor path.cwd, even in comments (docs/conventions.md,"
        " Functions)."
    )


@pytest.mark.parametrize("place", PLACES)
@pytest.mark.parametrize("function", FORBIDDEN)
def test_a_forbidden_call_fails_in_a_test_file(tmp_path: Path, function: str, place: str) -> None:
    lines = findings(tmp_path, "tests/plan.tftest.hcl", place.format(f=function))
    assert [line.split(":")[0] for line in lines] == [
        "MODULE-FUNC-001 aws/m1/tests/plan.tftest.hcl"
    ]


@pytest.mark.parametrize("gap", ["/* c */", "/* a\n  b */"])
def test_any_core_call_fails(tmp_path: Path, gap: str) -> None:
    [line] = findings(tmp_path, "main.tf", f"x = core {gap} ::upper(var.x)\n")
    assert line.startswith(f"MODULE-FUNC-001 aws/m1/main.tf:1: core {' '.join(gap.split())} ::")


@pytest.mark.parametrize("text", ["x = path.cwd", 'x = "${path.cwd}"', "x = [path /*\n*/ .\n cwd]"])
def test_the_working_directory_fails(tmp_path: Path, text: str) -> None:
    [line] = findings(tmp_path, "main.tf", text + "\n")
    assert line.startswith("MODULE-FUNC-001 aws/m1/main.tf:1: path") and "reads files" in line


def test_other_functions_and_names_pass(tmp_path: Path) -> None:
    assert findings(tmp_path, "main.tf", CLEAN) == []
    long = "file" + " /* # */ # (\n" * 20_000 + "x"  # no backtracking without end
    assert findings(tmp_path, "main.tf", long) == []


@pytest.mark.parametrize("name", ["main.tf", "tests/plan.tftest.hcl"])
def test_a_tflint_ignore_comment_fails(tmp_path: Path, name: str) -> None:
    text = "# tflint-ignore: aws_x\na = 1 # tflint-ignore-file: all\n"
    assert findings(tmp_path, name, text) == [
        f"MODULE-FUNC-002 aws/m1/{name}:{n}: tflint-ignore turns tflint findings off. "
        "Fix what tflint reports instead of turning it off."
        for n in (1, 2)
    ]


def test_the_forbidden_names_are_the_file_template_and_path_functions() -> None:
    names = NAMES.read_text(encoding="utf-8").split()  # tofu metadata functions -json
    plain = {name.removeprefix("core::") for name in names}
    assert set(FORBIDDEN) == {name for name in plain if re.search("file|template|path", name)}
    assert sorted({*plain, *(f"core::{name}" for name in plain)}) == names
