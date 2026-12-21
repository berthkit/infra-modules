"""ci-ok passes only when every job it needs succeeded; anything else fails."""

import ast
import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / ".github" / "scripts" / "ci_ok.py"
GREEN = {"lint": "success", "test": "success"}


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("ci_ok", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["ci_ok"] = module  # dataclasses look the module up while it loads
    spec.loader.exec_module(module)
    return module


ci_ok = _load()


def _needs(**results: str) -> dict[str, object]:
    """``toJSON(needs)``: the given results over GREEN."""
    return {job: {"result": result, "outputs": {}} for job, result in (GREEN | results).items()}


def _decide(needs: dict[str, object]) -> dict[str, bool]:
    return {verdict.job: verdict.ok for verdict in ci_ok.decide(needs)}


def _main(needs: object, capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    code = ci_ok.main({"NEEDS": needs if isinstance(needs, str) else json.dumps(needs)})
    return code, capsys.readouterr().out


def test_the_expected_jobs_are_the_jobs_of_ci() -> None:
    assert ci_ok.EXPECTED_JOBS == ("lint", "test")


def test_every_job_green_passes(capsys: pytest.CaptureFixture[str]) -> None:
    assert _decide(_needs()) == {"lint": True, "test": True}
    code, out = _main(_needs(), capsys)
    assert code == 0
    assert out == "ok   lint success\nok   test success\n"


@pytest.mark.parametrize("job", ["lint", "test"])
@pytest.mark.parametrize("result", ["failure", "cancelled", "skipped", "abandoned"])
def test_any_other_result_fails(job: str, result: str, capsys: pytest.CaptureFixture[str]) -> None:
    # skipped too: a skipped job would otherwise count as passed.
    assert _decide(_needs(**{job: result}))[job] is False
    code, out = _main(_needs(**{job: result}), capsys)
    assert code == 1
    assert f"FAIL {job} {result}: required\n" in out
    assert f"::error title=ci-ok::{job} {result}: required\n" in out


@pytest.mark.parametrize(
    "entry", [{"result": "weird"}, {"result": 1}, {}, "success", None, {"outputs": {}}]
)
def test_an_unknown_result_fails(entry: object) -> None:
    needs = _needs()
    needs["test"] = entry
    assert _decide(needs)["test"] is False


def test_a_missing_job_fails(capsys: pytest.CaptureFixture[str]) -> None:
    needs = _needs()
    del needs["test"]
    assert _decide(needs) == {"lint": True, "test": False}
    code, out = _main(needs, capsys)
    assert code == 1
    assert "FAIL test absent: missing from needs\n" in out


def test_an_unknown_job_fails_even_when_green() -> None:
    assert _decide(_needs(extra="success")) == {"extra": False, "lint": True, "test": True}


@pytest.mark.parametrize("needs", ["", "not json", "[]", "{}", '"x"', "null"])
def test_needs_that_are_not_a_non_empty_object_fail(
    needs: str, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out = _main(needs, capsys)
    assert code == 1
    assert out.startswith("FAIL ci-ok: NEEDS is not")
    assert "::error title=ci-ok::NEEDS is not" in out


def test_names_from_the_needs_are_written_safely(capsys: pytest.CaptureFixture[str]) -> None:
    code, out = _main(_needs(**{"x\n::error::y": "success"}), capsys)
    assert code == 1
    assert "FAIL x???error??y success: not a job of ci.yml\n" in out
    assert "\n::error::y" not in out


def test_the_script_runs_alone_on_the_runner_python() -> None:
    # ubuntu-24.04 has Python 3.12 as python3; ci-ok checks out only .github/scripts.
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"), feature_version=(3, 12))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= set(sys.stdlib_module_names)
