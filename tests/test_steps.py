import json
from pathlib import Path
from typing import Any

import pytest

from conftest import TOOLS, FakeRunner, answer
from modcheck.findings import Finding, ToolError
from modcheck.isolation import Result
from modcheck.steps import Steps, checkov_findings

SUMMARY = {"passed": 1, "failed": 0, "skipped": 0, "parsing_errors": 0, "resource_count": 1}
FAILED = {"check_id": "CKV_AWS_18", "resource": "aws_s3_bucket.this", "file_path": "\\main.tf"}


def no_iam(stdout: str) -> tuple[str, list[Finding]]:
    return "iam 0 documents checked, 0 policy documents in code", []


def report(summary: dict[str, Any], **results: Any) -> str:
    return json.dumps({"check_type": "terraform", "results": results, "summary": summary})


def skipped(reason: str | None) -> dict[str, Any]:
    return {**FAILED, "check_result": {"result": "SKIPPED", "suppress_comment": reason}}


FIX = "Fix the resource, or skip the check in its block with a reason."
FAIL = f"MODULE-CHECKOV-001 aws/m1/main.tf: CKV_AWS_18 aws_s3_bucket.this. {FIX}"
FAILED_ONLY = f"MODULE-CHECKOV-001 aws/m1: 2 failed checks. {FIX}"  # no list of checks
PARSE = "Make every file parse; Checkov skips a file it cannot parse."
PARSE_ERROR = f"MODULE-CHECKOV-002 aws/m1/a.tf: Checkov could not parse the file. {PARSE}"
EMPTY = f"MODULE-CHECKOV-002 aws/m1: Checkov scanned no resource of 2. {PARSE}"
REASON = "MODULE-CHECKOV-003 aws/m1/main.tf: CKV_AWS_18 has no reason. Give the reason: "
REASON += "# checkov:skip=<ID>:<reason>."


@pytest.mark.parametrize(
    ("result", "managed", "lines"),
    [
        (Result(0, report(SUMMARY), ""), 1, []),
        (Result(0, json.dumps({**SUMMARY, "resource_count": 0}), ""), 0, []),  # nothing to scan
        (Result(1, report({**SUMMARY, "failed": 1}, failed_checks=[FAILED]), ""), 1, [FAIL]),
        (Result(1, report({**SUMMARY, "failed": 2}), ""), 1, [FAILED_ONLY]),
        (
            Result(0, report({**SUMMARY, "parsing_errors": 1}, parsing_errors=["/a.tf"]), ""),
            1,
            [PARSE_ERROR],
        ),
        (Result(0, report({**SUMMARY, "resource_count": 0}), ""), 2, [EMPTY]),
        (
            Result(0, report(SUMMARY, skipped_checks=[skipped("No comment provided")]), ""),
            1,
            [REASON],
        ),
        (Result(0, report(SUMMARY, skipped_checks=[skipped(None)]), ""), 1, [REASON]),
        (Result(0, report(SUMMARY, skipped_checks=[skipped("Fixture; a reason.")]), ""), 1, []),
    ],
)
def test_checkov_findings(result: Result, managed: int, lines: list[str]) -> None:
    found = [f.line() for f in checkov_findings("aws/m1", result, managed)]
    assert found == lines


@pytest.mark.parametrize(
    "result",
    [
        Result(2, report(SUMMARY), ""),  # a code outside 0 and 1
        Result(1, report(SUMMARY), ""),  # 1 without a failed check
        Result(0, "not json", ""),
        Result(0, json.dumps({"check_type": "terraform", "results": {}}), ""),  # no summary
        Result(0, json.dumps([{}, {}]), ""),
    ],
)
def test_a_checkov_result_not_understood_is_an_error(result: Result) -> None:
    with pytest.raises(ToolError):
        checkov_findings("aws/m1", result, 1)


@pytest.mark.parametrize(("code", "runs", "left"), [(1, 1, False), (0, 2, False), (0, 1, True)])
def test_tofu_test_fails_on_its_code_a_missing_run_or_left_state(
    tmp_path: Path, code: int, runs: int, left: bool
) -> None:
    def reply(argv: list[str], cwd: Path) -> Result:
        if "test" in argv:
            if left:
                (cwd / "errored_test.tfstate").write_text("{}", encoding="utf-8")
            return Result(code, answer()(argv, cwd).stdout, "")
        return answer()(argv, cwd)

    steps = Steps(FakeRunner(reply), TOOLS, "aws/m1")
    steps.all(tmp_path, tmp_path, runs, 0, no_iam)
    assert [f.code for f in steps.findings] == ["MODULE-TEST-004"]
    assert "Make every run block pass" in steps.findings[0].line()


def test_a_failed_tofu_test_reports_its_errors_without_time_stamps(tmp_path: Path) -> None:
    error: dict[str, object] = {"@level": "error", "@timestamp": "2026-12-18T11:28:04+01:00"}
    error["diagnostic"] = {"summary": "Test assertion failed", "range": {"filename": "t.hcl"}}

    def reply(argv: list[str], cwd: Path) -> Result:
        return Result(1, json.dumps(error), "") if "test" in argv else answer()(argv, cwd)

    steps = Steps(FakeRunner(reply), TOOLS, "aws/m1")
    steps.all(tmp_path, tmp_path, 1, 0, no_iam)
    [finding] = steps.findings
    assert finding.message == "tofu test ended with code 1: t.hcl: Test assertion failed"


def test_a_policy_directory_without_a_test_fails(tmp_path: Path) -> None:
    def reply(argv: list[str], cwd: Path) -> Result:
        none = "0 tests, 0 passed, 0 warnings, 0 failures, 0 exceptions, 0 skipped\n"
        return Result(0, none, "") if "verify" in argv else answer()(argv, cwd)

    (tmp_path / "policy").mkdir()
    steps = Steps(FakeRunner(reply), TOOLS, "aws/m1")
    steps.all(tmp_path, tmp_path, 1, 0, no_iam)
    assert [f.line() for f in steps.findings] == [
        "MODULE-TOOL-001 aws/m1/policy: conftest verify ran no test; add policy/<name>_test.rego. "
        "Fix what the tool reports; run modcheck check again."
    ]


def test_iam_reads_the_plans_of_a_passed_tofu_test(tmp_path: Path) -> None:
    seen: list[str] = []

    def iam(stdout: str) -> tuple[str, list[Finding]]:
        seen.append(stdout)
        return "iam 1 documents checked, 0 in code", [Finding("m", "MODULE-IAM-001", "", "x")]

    runner = FakeRunner()
    steps = Steps(runner, TOOLS, "aws/m1")
    steps.all(tmp_path, tmp_path, 1, 0, iam)
    [test] = [argv for argv, _ in runner.calls if argv[:2] == ["tofu", "test"]]
    assert test[2:] == ["-json", "-verbose", "-no-color"]
    assert seen == [answer()(test, tmp_path).stdout]
    at = steps.lines.index("STEP aws/m1: tofu test exit 0, 1/1 runs passed")
    assert steps.lines[at + 1] == "STEP aws/m1: iam 1 documents checked, 0 in code"
    assert [f.code for f in steps.findings] == ["MODULE-IAM-001"]


@pytest.mark.parametrize("error", [{"@level": "error", "diagnostic": {"summary": "bad"}}, {}])
def test_after_a_failed_tofu_test_iam_is_skipped_and_no_plan_is_reported(
    tmp_path: Path, error: dict[str, Any]
) -> None:
    plan = {"type": "test_plan", "test_plan": {"variables": {"x": {"value": "FAKE-SECRET-42"}}}}

    def reply(argv: list[str], cwd: Path) -> Result:
        out = f"{json.dumps(plan)}\n{json.dumps(error)}"
        return Result(1, out, "Error") if "test" in argv else answer()(argv, cwd)

    def iam(stdout: str) -> tuple[str, list[Finding]]:
        raise AssertionError("iam ran after a failed tofu test")

    steps = Steps(FakeRunner(reply), TOOLS, "aws/m1")
    steps.all(tmp_path, tmp_path, 1, 0, iam)
    assert "SKIP aws/m1: iam (after tofu test failed)" in steps.lines
    [finding] = steps.findings
    assert finding.code == "MODULE-TEST-004" and "FAKE-SECRET" not in finding.line()
