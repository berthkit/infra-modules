import json
from typing import Any

import pytest

from modcheck import tftest
from modcheck.tftest import coverage_findings, passed_runs, run_count, static_findings

PLAN = {"command": "${plan}"}
FAKE: dict[str, Any] = {"region": "eu-west-1", "access_key": "offline", "secret_key": "offline"}
SKIPS = ["skip_credentials_validation", "skip_metadata_api_check", "skip_region_validation"]
FAKE |= dict.fromkeys([*SKIPS, "skip_requesting_account_id"], True)
GOOD = {
    "variables": [{"name": "x"}],
    "mock_provider": {"aws": [{}, {"alias": "east", "mock_data": {"aws_x": [{}]}}]},
    "provider": {"aws": [FAKE]},
    "override_resource": [{"target": "${aws_x.y}"}],
    "run": {"plan": [{**PLAN, "assert": [{}], "variables": [{}], "plan_options": [{}]}]},
}
AWS = {"name": "aws", "full_name": "registry.opentofu.org/hashicorp/aws"}
TERRAFORM = {"name": "terraform", "full_name": "terraform.io/builtin/terraform"}
CASES: dict[str, tuple[dict[str, Any], str]] = {
    "no run": ({"run": {}}, "MODULE-TEST-001"),
    "default command": ({"run": {"plan": [{}]}}, "MODULE-TEST-002"),
    "apply": ({"run": {"plan": [{"command": "${apply}"}]}}, "MODULE-TEST-002"),
    "quoted plan": ({"run": {"plan": [{"command": "plan"}]}}, "MODULE-TEST-002"),
    "run.module": ({"run": {"plan": [{**PLAN, "module": [{"source": "./x"}]}]}}, "MODULE-TEST-002"),
    "run.state_key": ({"run": {"plan": [{**PLAN, "state_key": "x"}]}}, "MODULE-TEST-002"),
    "unknown block": ({"override_module": [{}]}, "MODULE-TEST-002"),
    "mock source": ({"mock_provider": {"aws": [{"source": "../x"}]}}, "MODULE-TEST-002"),
    "profile": ({"provider": {"aws": [{**FAKE, "profile": "prod"}]}}, "MODULE-TEST-003"),
    "assume_role": ({"provider": {"aws": [{**FAKE, "assume_role": [{}]}]}}, "MODULE-TEST-003"),
    "endpoints": ({"provider": {"aws": [{**FAKE, "endpoints": [{}]}]}}, "MODULE-TEST-003"),
    "shared files": (
        {"provider": {"aws": [{**FAKE, "shared_config_files": []}]}},
        "MODULE-TEST-003",
    ),
    "real key": ({"provider": {"aws": [{**FAKE, "secret_key": "${var.k}"}]}}, "MODULE-TEST-003"),
    "missing flag": (
        {"provider": {"aws": [{**FAKE, "skip_region_validation": False}]}},
        "MODULE-TEST-003",
    ),
    "region expression": (
        {"provider": {"aws": [{**FAKE, "region": "${var.r}"}]}},
        "MODULE-TEST-003",
    ),
    "region directive": (
        {"provider": {"aws": [{**FAKE, "region": "%{ if true }eu-west-1%{ endif }"}]}},
        "MODULE-TEST-003",
    ),
    "alias directive": (
        {"provider": {"aws": [{**FAKE, "alias": "%{if true}e%{endif}"}]}},
        "MODULE-TEST-003",
    ),
    "other provider": ({"provider": {"scaleway": [FAKE]}}, "MODULE-TEST-003"),
}
TEST_002 = "Use only the blocks of the allow list; every run says command = plan."
MESSAGES = {  # what is wrong and what to do
    "default command": f"run plan does not say command = plan. {TEST_002}",
    "run.module": f"run plan: module is not allowed. {TEST_002}",
    "unknown block": f"override_module is not allowed in a test file. {TEST_002}",
    "mock source": f"mock_provider aws: source is not allowed. {TEST_002}",
    "region directive": "provider aws: alias and region must be plain strings. Mock the provider",
}


def test_a_file_that_plans_against_mocks_and_fake_keys_passes() -> None:
    tests = {"tests/plan.tftest.hcl": GOOD}
    assert static_findings("aws/m1", tests) == []
    providers = {"aws": AWS, "aws.east": AWS}
    assert coverage_findings("aws/m1", tests, providers) == []
    assert run_count(tests) == 1


@pytest.mark.parametrize("case", sorted(CASES))
def test_anything_else_fails_before_tofu_test(case: str) -> None:
    body, code = CASES[case]
    findings = static_findings("aws/m1", {"tests/plan.tftest.hcl": {**GOOD, **body}})
    assert {(f.code, f.path) for f in findings} == {(code, "tests/plan.tftest.hcl")}
    assert all(f.line().startswith(f"{code} aws/m1/tests/plan.tftest.hcl: ") for f in findings)
    assert case not in MESSAGES or MESSAGES[case] in findings[0].line()


def test_a_module_without_a_test_file_fails() -> None:
    [finding] = static_findings("aws/m1", {})
    assert (finding.code, finding.path) == ("MODULE-TEST-001", "tests")
    assert "Add tests/<name>.tftest.hcl" in finding.line()


@pytest.mark.parametrize(
    ("providers", "missing"),
    [
        ({"aws.west": AWS}, "aws.west"),  # an alias without its mock
        ({"terraform": TERRAFORM}, "terraform"),  # the built-in provider needs a mock too
        ({"tls": {"name": "tls", "full_name": "registry.opentofu.org/hashicorp/tls"}}, "tls"),
    ],
)
def test_every_provider_of_the_module_is_mocked_or_faked(
    providers: dict[str, Any], missing: str
) -> None:
    [finding] = coverage_findings("aws/m1", {"tests/plan.tftest.hcl": GOOD}, providers)
    assert finding.code == "MODULE-TEST-003" and f"provider {missing} " in finding.message
    assert "Mock the provider" in finding.line()


def test_fake_keys_are_only_for_hashicorp_aws() -> None:
    other = {"aws": {"name": "aws", "full_name": "registry.example.com/someone/aws"}}
    tests = {"tests/plan.tftest.hcl": {"provider": {"aws": [FAKE]}, "run": GOOD["run"]}}
    [finding] = coverage_findings("aws/m1", tests, other)
    assert finding.message.endswith("can only be mocked")


def test_passed_runs_count_distinct_passing_runs() -> None:
    def line(run: str, status: str) -> str:
        return json.dumps(
            {"type": "test_run", "test_run": {"path": "t", "run": run, "status": status}}
        )

    lines = [line("a", "pass"), line("a", "pass"), line("b", "fail"), json.dumps({"type": "x"})]
    assert passed_runs("\n".join(lines)) == 1


def test_the_errors_of_tofu_test_are_its_diagnostics_without_time_stamps() -> None:
    stamp = {"@timestamp": "2026-12-18T11:28:04.779130+01:00", "@testrun": "plan"}
    where = {"filename": "tests\\plan.tftest.hcl", "start": {"line": 9}}
    error = {"summary": "Test assertion failed", "detail": "Wrong\n name", "range": where}
    lines = [
        {**stamp, "@level": "info", "type": "test_run", "test_run": {"status": "fail"}},
        {**stamp, "@level": "error", "type": "diagnostic", "diagnostic": error},
        {**stamp, "@level": "warn", "type": "diagnostic", "diagnostic": {"summary": "W"}},
        {**stamp, "@level": "error", "type": "diagnostic", "diagnostic": {"summary": "No file"}},
    ]
    text = tftest.error_diagnostics("\n".join(map(json.dumps, lines)))
    assert text == "tests/plan.tftest.hcl: Test assertion failed: Wrong name; No file"
