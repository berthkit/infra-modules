"""The order of the checks and the command lines of the tools, with a fake runner."""

import io
import json
import re
import shutil
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from conftest import TOOLS, FakeRunner, answer, write
from modcheck import cli, reference
from modcheck.agent import current_platform
from modcheck.findings import ToolError, escape
from modcheck.isolation import Result
from modcheck.tftest import SKIPS
from modcheck.tools import CAPABILITIES, PROVIDERS_LOCK, TFLINT_CONFIG, check_mirror
from test_iam import REFERENCE  # the fake service fakesvc
from test_reference import LAST, server  # the fake host of the service reference: no network

EMPTY = "managed: []\ndata: []\nephemeral: []\n"
MODULE = {"aws/m1/main.tf": "", "aws/m1/tests/plan.tftest.hcl": "", "aws/m1/policy/a.rego": ""}
MODULE["aws/m1/types.yaml"] = EMPTY.replace("data: []", "data: [aws_partition]")
AWS = {"aws": {"name": "aws", "full_name": "registry.opentofu.org/hashicorp/aws"}}
SHOW = {
    "provider_config": AWS,
    "root_module": {"resources": [{"mode": "data", "type": "aws_partition"}]},
}
MOCKED = {"run": {"plan": [{"command": "${plan}"}]}, "mock_provider": {"aws": [{}]}}
TESTS = {"tests/plan.tftest.hcl": MOCKED}
PROVIDER = {"access_key": "offline", "secret_key": "offline"} | dict.fromkeys(SKIPS, True)
ALL = ["conftest parse", "tofu show", "tofu fmt", "tofu init", "tofu validate", "tofu test"]
ALL += ["tflint --config", "checkov", "conftest verify"]


def run_check(tmp_path: Path, files: dict[str, str], reply: Any = None) -> FakeRunner:
    repo = write(tmp_path / "repo", files)
    runner = FakeRunner(reply or answer({"tests/plan.tftest.hcl": MOCKED}, SHOW))
    lines, findings = cli.check_module(runner, TOOLS, repo, "aws/m1", tmp_path / "work", REFERENCE)
    runner.findings = findings  # type: ignore[attr-defined]
    runner.lines = lines  # type: ignore[attr-defined]
    for _, cwd in runner.calls:  # never in the repository: in the copy or a neutral directory
        assert cwd in (tmp_path / "work" / "module", tmp_path / "work" / "neutral")
    return runner


def test_a_good_module_runs_every_tool_in_order(tmp_path: Path) -> None:
    runner = run_check(tmp_path, MODULE)
    assert runner.tools() == ALL and runner.findings == []  # type: ignore[attr-defined]
    argv = {" ".join(a[:2]) if a[0] != "py" else "checkov": (a, cwd) for a, cwd in runner.calls}
    init, _ = argv["tofu init"]
    assert {"-backend=false", "-get=false", "-lockfile=readonly"} <= set(init)
    tflint, _ = argv["tflint --config"]
    assert tflint[2] == str(TFLINT_CONFIG)
    checkov, cwd = argv["checkov"]
    assert checkov[3:5] == ["-d", str(tmp_path / "work" / "module")] and cwd.name == "neutral"
    assert "--skip-download" in checkov and "--quiet" not in checkov
    verify, _ = argv["conftest verify"]
    assert verify[-1] == str(CAPABILITIES) and verify[-2] == "--capabilities"
    lock = (tmp_path / "work" / "module" / ".terraform.lock.hcl").read_text(encoding="utf-8")
    assert lock.startswith('provider "registry.opentofu.org/hashicorp/aws" {')
    assert lock in PROVIDERS_LOCK.read_text(encoding="utf-8")
    assert "STEP aws/m1: tofu test exit 0, 1/1 runs passed" in runner.lines  # type: ignore[attr-defined]


@pytest.mark.parametrize("bad", ["aws/m1/x.tofu", "aws/m1/.tflint.d/p", "aws/m1/.checkov.yaml"])
def test_a_file_finding_starts_no_process(tmp_path: Path, bad: str) -> None:
    runner = run_check(tmp_path, {**MODULE, bad: ""})
    assert runner.calls == [] and runner.findings[0].code == "MODULE-FILES-001"  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("bodies", "code"),
    [
        ({"versions.tf": {"terraform": [{"encryption": [{}]}]}}, "MODULE-BLOCK-001"),
        ({"main.tf": {"provider": {"aws": [{}]}}}, "MODULE-BLOCK-001"),
        ({"tests/plan.tftest.hcl": {"run": {"x": [{"command": "${apply}"}]}}}, "MODULE-TEST-002"),
    ],
)
def test_a_block_or_test_file_finding_starts_no_tofu(
    tmp_path: Path, bodies: dict[str, Any], code: str
) -> None:
    runner = run_check(tmp_path, {**MODULE, "aws/m1/versions.tf": ""}, answer(bodies, SHOW))
    assert runner.tools() == ["conftest parse"]  # every .tf file, not only main.tf
    assert [(f.code, f.path) for f in runner.findings] == [(code, *bodies)]  # type: ignore[attr-defined]


@pytest.mark.parametrize("rel", ["main.tf", "tests/plan.tftest.hcl"])
def test_a_forbidden_call_starts_no_tofu(tmp_path: Path, rel: str) -> None:
    runner = run_check(tmp_path, {**MODULE, f"aws/m1/{rel}": 'x = abspath(".")\n'})
    assert runner.tools() == ["conftest parse"]
    assert [(f.code, f.path) for f in runner.findings] == [("MODULE-FUNC-001", f"{rel}:1")]  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("body", "code"),
    [
        ({"resource": {"aws_s3_bucket": {"b": [{"bucket": "x"}]}}}, "MODULE-STATE-001"),
        ({"removed": [{"from": "${aws_s3_bucket.b}"}]}, "MODULE-STATE-002"),
    ],
)
def test_a_data_protection_finding_starts_no_tofu(
    tmp_path: Path, body: dict[str, Any], code: str
) -> None:
    runner = run_check(tmp_path, MODULE, answer({"main.tf": body}, SHOW))
    assert runner.tools() == ["conftest parse"]
    [finding] = runner.findings  # type: ignore[attr-defined]
    assert finding.line().startswith(f"{code} aws/m1/main.tf: ")


def test_a_parse_error_is_a_finding_before_tofu(tmp_path: Path) -> None:
    runner = run_check(tmp_path, MODULE, lambda argv, cwd: Result(1, "", "Unclosed block"))
    assert runner.tools() == ["conftest parse"]
    assert runner.findings[0].code == "MODULE-BLOCK-001"  # type: ignore[attr-defined]


def test_an_unmocked_provider_stops_after_show(tmp_path: Path) -> None:
    runner = run_check(tmp_path, MODULE, answer({}, SHOW))
    assert runner.tools() == ["conftest parse", "tofu show"]
    assert runner.findings[0].code == "MODULE-TEST-003"  # type: ignore[attr-defined]


DYNAMIC: dict[str, Any] = {
    "data": {"aws_iam_policy_document": {"d": [{"dynamic": {"statement": [{}]}}]}}
}


def test_a_type_outside_the_list_stops_after_show(tmp_path: Path) -> None:
    reply = answer({"main.tf": DYNAMIC, **TESTS}, SHOW)  # D12 findings are kept (WA5, WA6)
    runner = run_check(tmp_path, {**MODULE, "aws/m1/types.yaml": EMPTY}, reply)
    assert runner.tools() == ["conftest parse", "tofu show"]
    codes = sorted(f.code for f in runner.findings)  # type: ignore[attr-defined]
    assert codes == ["MODULE-IAM-004", "MODULE-TYPES-001"]


def test_iam_003_stops_before_tofu_and_the_rule_on_documents_stops_nothing(
    tmp_path: Path,
) -> None:
    topic: dict[str, Any] = {"resource": {"aws_sns_topic": {"t": [{}]}}} | DYNAMIC
    runner = run_check(tmp_path, MODULE, answer({"main.tf": topic, **TESTS}, SHOW))
    assert runner.tools() == ["conftest parse"]
    lines = [f.line() for f in runner.findings]  # type: ignore[attr-defined]
    assert [line[:14] for line in lines] == ["MODULE-IAM-003", "MODULE-IAM-004"]
    assert "Add the type to POLICY_ATTRIBUTES" in lines[0] and "as literals" in lines[1]
    runner = run_check(tmp_path / "2", MODULE, answer({"main.tf": DYNAMIC, **TESTS}, SHOW))
    assert runner.tools() == ALL  # WA5: tofu test still runs
    assert sorted(f.code for f in runner.findings) == ["MODULE-IAM-002", "MODULE-IAM-004"]  # type: ignore[attr-defined]
    assert "STEP aws/m1: iam 0 documents checked, 1 policy documents in code" in runner.lines  # type: ignore[attr-defined]


def test_the_documents_planned_by_a_real_test_file_are_checked(tmp_path: Path) -> None:
    real = {"run": {"p": [{"command": "${plan}"}]}, "provider": {"aws": [PROVIDER]}}
    code = {"resource": {"aws_s3_bucket_policy": {"this": [{"policy": "${data.d.json}"}]}}}
    document = {"Statement": {"Effect": "Deny", "Action": "fakesvc:Nope", "Resource": "*"}}
    after = {"after": {"policy": json.dumps(document)}, "after_unknown": {}}
    change = {"mode": "managed", "type": "aws_s3_bucket_policy", "name": "this", "change": after}
    change["address"] = "aws_s3_bucket_policy.this"
    plan: dict[str, Any] = {"type": "test_plan", "@testfile": "tests\\plan.tftest.hcl"}
    plan["test_plan"] = {"resource_changes": [change]}

    def reply(argv: list[str], cwd: Path) -> Result:
        done = answer({"main.tf": code, "tests/plan.tftest.hcl": real}, SHOW)(argv, cwd)
        return Result(0, f"{done.stdout}\n{json.dumps(plan)}", "") if "test" in argv else done

    runner = run_check(tmp_path, MODULE, reply)
    assert "STEP aws/m1: iam 1 documents checked, 0 policy documents in code" in runner.lines  # type: ignore[attr-defined]
    [finding] = runner.findings  # type: ignore[attr-defined]
    assert finding.line().startswith(
        "MODULE-IAM-001 aws/m1/tests/plan.tftest.hcl: aws_s3_bucket_policy.this policy: action "
        "fakesvc:Nope is not in the service reference. Use an action or condition key"
    )


def test_without_policy_conftest_verify_is_skipped(tmp_path: Path) -> None:
    files = {k: v for k, v in MODULE.items() if "policy" not in k}
    runner = run_check(tmp_path, files)
    assert runner.tools() == ALL[:-1]
    assert runner.lines[-1] == "SKIP aws/m1: conftest verify (the module has no policy/)"  # type: ignore[attr-defined]


def test_a_failed_step_is_a_finding(tmp_path: Path) -> None:
    def reply(argv: list[str], cwd: Path) -> Result:
        return (
            Result(3, "", "Error:\x1b[31m bad\n")
            if "validate" in argv
            else answer({"tests/plan.tftest.hcl": MOCKED}, SHOW)(argv, cwd)
        )

    runner = run_check(tmp_path, {k: v for k, v in MODULE.items() if "policy" not in k}, reply)
    assert runner.tools()[-1] == "tofu validate"
    [finding] = runner.findings  # type: ignore[attr-defined]
    assert finding.line() == (
        "MODULE-TOOL-001 aws/m1: tofu validate ended with code 3: Error:\\u001b[31m bad. "
        "Fix what the tool reports; run modcheck check again."
    )
    later = ["tofu test", "iam", "tflint", "checkov", "conftest verify"]
    assert runner.lines[-5:] == [f"SKIP aws/m1: {s} (after tofu validate failed)" for s in later]  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    "show", [Result(1, "{}", "Error: x"), Result(0, "no", ""), Result(0, "[]", "")]
)
def test_a_failed_tofu_show_is_an_error_never_a_pass(tmp_path: Path, show: Result) -> None:
    def reply(argv: list[str], cwd: Path) -> Result:
        return show if "show" in argv else answer({"tests/plan.tftest.hcl": MOCKED})(argv, cwd)

    runner = FakeRunner(reply)
    with pytest.raises(ToolError, match=f"^tofu show -json -module=. ended with code {show.code}"):
        repo = write(tmp_path / "r", MODULE)
        cli.check_module(runner, TOOLS, repo, "aws/m1", tmp_path / "w", REFERENCE)
    assert runner.tools() == ["conftest parse", "tofu show"]


def mirror(cache: Path, platform: str) -> Path:
    """The mirror of modcheck prepare for one platform, with an empty archive."""
    index = json.dumps({"archives": {platform: {"url": "p.zip"}}})
    return write(
        cache / "mirror/registry.opentofu.org/hashicorp/aws", {"6.74.0.json": index, "p.zip": ""}
    )


@pytest.mark.parametrize("broken", ["", "p.zip", "6.74.0.json", "other platform"])
def test_an_incomplete_mirror_is_an_error(tmp_path: Path, broken: str) -> None:
    folder = mirror(tmp_path, "other" if broken == "other platform" else current_platform())
    if broken.endswith(("zip", "json")):
        (folder / broken).unlink()
    if not broken:
        return check_mirror(tmp_path, current_platform())
    with pytest.raises(ToolError, match=r"is not in the mirror; run modcheck prepare$"):
        check_mirror(tmp_path, current_platform())


@pytest.fixture
def fake_check(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> list[FakeRunner]:
    made: list[FakeRunner] = []

    def isolation(*args: object, **kwargs: object) -> FakeRunner:
        made.append(FakeRunner(answer({}, {})))
        return made[-1]

    def fetch(cache: Path, services: Sequence[str]) -> None:
        made.append(FakeRunner(answer()))  # marks the fetch among the runners
        reference.fetch(cache, services, server())

    monkeypatch.setattr(cli, "verified_tools", lambda bin_dir, plugins: TOOLS)
    monkeypatch.setattr(cli, "Isolation", isolation)
    monkeypatch.setattr(cli, "SERVICES", ("fakesvc",))
    monkeypatch.setattr(cli, "fetch", fetch)
    mirror(tmp_path / "cache", current_platform())
    reference.fetch(tmp_path / "cache", ("fakesvc",), server())
    return made


def never_fetch(cache: Path, services: Sequence[str]) -> None:
    raise AssertionError("check fetched the service reference")


def check_args(tmp_path: Path, repo: Path) -> list[str]:
    cache = str(tmp_path / "cache")
    return ["check", "--bin-dir", str(tmp_path), "--cache", cache, "--repo", str(repo)]


def test_exit_codes_and_the_report(
    tmp_path: Path, fake_check: list[FakeRunner], capsys: pytest.CaptureFixture[str]
) -> None:
    files = {"aws/ok/main.tf": "", "aws/ok/tests/a.tftest.hcl": "", "aws/ok/types.yaml": EMPTY}
    args = check_args(tmp_path, write(tmp_path / "repo", files))
    assert cli.main(args) == 0
    repo = tmp_path / "repo"
    write(repo, {"aws/bad/main.tf": "", "aws/bad/x\x85INJECTED\u2028.tofu": "", "docs/x.tf": ""})
    assert cli.main(args) == 2
    out = capsys.readouterr().out.splitlines()
    findings = [line for line in out if line.startswith("MODULE-")]
    assert findings[0].startswith("MODULE-FILES-002 docs/x.tf: ")  # by module, code, path
    assert findings[1].startswith("MODULE-FILES-001 aws/bad/x\\u0085INJECTED\\u2028.tofu: ")
    assert escape("a\nb\rc\x1bd\x9be") == "a\\u000ab\\u000dc\\u001bd\\u009be"
    assert escape("~ \xa0\U0001f600") == "~ \\u00a0\\U0001f600"
    assert cli.main([*args, "aws/none"]) == 1 and cli.main([*args, "../x"]) == 1
    fake_check.clear()
    assert cli.main(["check", "--bin-dir", str(tmp_path), "--cache", str(tmp_path / "no")]) == 1


def test_the_report_is_printable_ascii_for_any_code_page(
    tmp_path: Path, fake_check: list[FakeRunner], monkeypatch: pytest.MonkeyPatch
) -> None:
    marks = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"  # text direction
    repo = write(tmp_path / "repo", {"aws/bad/main.tf": "", f"aws/bad/\u0444{marks}.tf": ""})
    pipe = io.BytesIO()  # print to a pipe on Windows: the code page, strict
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(pipe, "cp1250", write_through=True))
    assert cli.main(check_args(tmp_path, repo)) == 2
    report = pipe.getvalue().decode("ascii")  # fails on anything but ASCII
    escaped = "\\u202a\\u202b\\u202c\\u202d\\u202e\\u2066\\u2067\\u2068\\u2069"
    assert report.splitlines()[2].startswith(f"MODULE-FILES-001 aws/bad/\\u0444{escaped}.tf: ")


@pytest.mark.usefixtures("fake_check")
def test_a_tool_error_in_one_module_is_exit_code_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def reply(argv: list[str], cwd: Path) -> Result:
        return Result(1, "", "Error") if "show" in argv else answer()(argv, cwd)

    monkeypatch.setattr(cli, "Isolation", lambda *args, **kwargs: FakeRunner(reply))
    repo = write(tmp_path / "repo", {"aws/ok/main.tf": "", "aws/ok/tests/a.tftest.hcl": ""})
    assert cli.main(check_args(tmp_path, repo)) == 1
    out = capsys.readouterr().out.splitlines()
    assert out[2] == "ERROR aws/ok: tofu show -json -module=. ended with code 1: Error"


def test_prepare_builds_the_mirror_outside_any_module(
    tmp_path: Path, fake_check: list[FakeRunner], capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["prepare", "--bin-dir", str(tmp_path), "--cache", str(tmp_path / "c")]) == 0
    argv, cwd = fake_check[0].calls[0]
    assert argv[1:3] == ["providers", "mirror"] and argv[-1] == str(tmp_path / "c" / "mirror")
    assert fake_check[0].listings[0] == [".terraform.lock.hcl", "versions.tf"]
    assert cwd.name == "providers" and not cwd.is_relative_to(PROVIDERS_LOCK.parent)
    # The service reference after the mirror and the check of opa, then readable by check.
    assert len(fake_check) == 3 and fake_check[-1].calls == []
    assert reference.load(tmp_path / "c", ("fakesvc",)).sources
    folder = tmp_path / "c" / reference.DIRECTORY
    assert capsys.readouterr().out.splitlines()[-1].endswith(f", service reference in {folder}")


def test_the_report_starts_with_the_sources_of_the_reference(
    tmp_path: Path,
    fake_check: list[FakeRunner],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(cli, "fetch", never_fetch)
    sources = list(reference.load(tmp_path / "cache", ("fakesvc",)).sources)
    pattern = 'SOURCE service-reference {} last-modified "{}" etag "e1" sha256 [0-9a-f]{{64}} '
    pattern += "fetched [0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}"
    names = ["fakesvc.json", "global-condition-keys.json"]
    for name, line in zip(names, sources, strict=True):
        assert re.fullmatch(pattern.format(re.escape(name), re.escape(LAST)), line)
    files = {"aws/ok/main.tf": "", "aws/ok/tests/a.tftest.hcl": "", "aws/ok/types.yaml": EMPTY}
    repo = write(tmp_path / "repo", files)
    for code in (0, 2):
        if code:
            write(repo, {"aws/bad/main.tf": ""})
        assert cli.main(check_args(tmp_path, repo)) == code
        out = capsys.readouterr().out.splitlines()
        assert out[:2] == sources and len(out) > 2
        assert not any(line.startswith("SOURCE") for line in out[2:])


@pytest.mark.parametrize("broken", ["missing", "changed", "extra"])
def test_check_needs_the_reference_before_any_module(
    tmp_path: Path,
    fake_check: list[FakeRunner],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    broken: str,
) -> None:
    monkeypatch.setattr(cli, "fetch", never_fetch)
    folder = tmp_path / "cache" / reference.DIRECTORY
    if broken == "missing":
        shutil.rmtree(folder)
    else:
        (folder / ("fakesvc.json" if broken == "changed" else "x.json")).write_bytes(b"{}")
    repo = write(tmp_path / "repo", {"scaleway/ok/main.tf": "", "scaleway/ok/types.yaml": EMPTY})
    fake_check.clear()
    for modules in ([], ["scaleway/ok"], ["aws/none"]):  # without aws_*, or a bad selection
        assert cli.main([*check_args(tmp_path, repo), *modules]) == 1
        out = capsys.readouterr().out.splitlines()
        assert len(out) == 1 and re.fullmatch(r"ERROR: .*; run modcheck prepare", out[0])
    assert fake_check == []  # no runner: neither opa nor a module


def test_the_cache_is_refused_inside_the_repository(
    tmp_path: Path,
    fake_check: list[FakeRunner],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(cli, "ROOT", tmp_path / "root")  # a failure writes nothing in ROOT
    repo = write(tmp_path / "repo", {"aws/ok/main.tf": ""})
    inside = tmp_path / "root" / "cache"
    fake_check.clear()
    for command, cache, more in (
        ("prepare", inside, []),
        ("check", inside, ["--repo", str(repo)]),
        ("check", repo / "c", ["--repo", str(repo)]),
    ):
        args = [command, "--bin-dir", str(tmp_path), "--cache", str(cache), *more]
        assert cli.main(args) == 1
        assert re.fullmatch(r"ERROR: --cache .* is inside .*", capsys.readouterr().out.strip())
    assert fake_check == [] and not inside.exists() and not (repo / "c").exists()
