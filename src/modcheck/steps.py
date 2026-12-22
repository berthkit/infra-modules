"""The tool steps on the copy of a module, after the static checks passed."""

import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from modcheck.findings import Finding, ToolError
from modcheck.isolation import Result, Runner
from modcheck.tftest import error_diagnostics, passed_runs
from modcheck.tools import CAPABILITIES, TFLINT_CONFIG

INIT = ("init", "-backend=false", "-get=false", "-lockfile=readonly", "-input=false", "-no-color")
SUMMARY = ("failed", "parsing_errors", "resource_count")
NO_REASON = {"", "No comment provided"}
LATER = ("tofu test", "iam", "tflint", "checkov", "conftest verify")
# The stdout of a passed tofu test -verbose -> the text of its STEP line and the findings.
Planned = Callable[[str], tuple[str, list[Finding]]]
_TESTS_RAN = re.compile(r"^[1-9][0-9]* tests?, ", re.MULTILINE)


def _tail(result: Result) -> str:
    return " ".join(f"{result.stdout}\n{result.stderr}".split())[-1500:]


class Steps:
    """Runs each tool on one copy; each step adds a line for the report."""

    def __init__(self, runner: Runner, tools: dict[str, list[str]], key: str) -> None:
        self.runner, self.tools, self.key = runner, tools, key
        self.lines: list[str] = []
        self.findings: list[Finding] = []

    def run(self, name: str, argv: list[str], cwd: Path, timeout: float) -> Result:
        result = self.runner.run(argv, cwd, timeout)
        self.lines.append(f"STEP {self.key}: {name} exit {result.code}")
        return result

    def simple(self, name: str, argv: list[str], cwd: Path, timeout: float) -> Result:
        result = self.run(name, argv, cwd, timeout)
        if result.code != 0:
            message = f"{name} ended with code {result.code}: {_tail(result)}"
            self.findings.append(Finding(self.key, "MODULE-TOOL-001", "", message))
        return result

    def all(self, copy: Path, neutral: Path, runs: int, managed: int, iam: Planned) -> None:
        tofu = self.tools["tofu"]
        first = (
            ("tofu fmt", ("fmt", "-check", "-recursive", "-no-color"), 60.0),
            ("tofu init", INIT, 300.0),
            ("tofu validate", ("validate", "-no-color"), 180.0),
        )
        for index, (name, args, timeout) in enumerate(first):
            if self.simple(name, [*tofu, *args], copy, timeout).code != 0:
                for later in [*(step[0] for step in first[index + 1 :]), *LATER]:
                    self.lines.append(f"SKIP {self.key}: {later} (after {name} failed)")
                return  # the later steps need what failed
        test = self.run("tofu test", [*tofu, "test", "-json", "-verbose", "-no-color"], copy, 600.0)
        passed = passed_runs(test.stdout)
        self.lines[-1] += f", {passed}/{runs} runs passed"
        if test.code != 0:  # the diagnostics, not the raw lines with their time stamps
            errors = error_diagnostics(test.stdout)[:1500] or _tail(Result(0, "", test.stderr))
            message = f"tofu test ended with code {test.code}: {errors}"
            self.findings.append(Finding(self.key, "MODULE-TEST-004", "", message))
        elif passed != runs:
            message = f"{passed} of {runs} run blocks passed"
            self.findings.append(Finding(self.key, "MODULE-TEST-004", "", message))
        if (copy / "errored_test.tfstate").exists():
            message = "tofu test left errored_test.tfstate: a run applied something"
            self.findings.append(Finding(self.key, "MODULE-TEST-004", "", message))
        if test.code == 0:  # the plans of a failed tofu test are not checked (Z1.4.1c, D9)
            text, found = iam(test.stdout)  # the stdout (secrets too) stays in memory (W18)
            self.lines.append(f"STEP {self.key}: {text}")
            self.findings += found
        else:
            self.lines.append(f"SKIP {self.key}: iam (after tofu test failed)")
        tflint = [*self.tools["tflint"], "--config", str(TFLINT_CONFIG), "--no-color"]
        self.simple("tflint", [*tflint, "--format", "compact"], copy, 180.0)
        checkov = [*self.tools["checkov"], "-d", str(copy), "--framework", "terraform"]
        result = self.run("checkov", [*checkov, "--skip-download", "-o", "json"], neutral, 600.0)
        self.findings += checkov_findings(self.key, result, managed)
        if (copy / "policy").is_dir():
            verify = [*self.tools["conftest"], "verify", "-p", "policy", "--no-color"]
            argv = [*verify, "--capabilities", str(CAPABILITIES)]
            done = self.simple("conftest verify", argv, copy, 120.0)
            if done.code == 0 and not _TESTS_RAN.search(done.stdout):
                message = "conftest verify ran no test; add policy/<name>_test.rego"
                self.findings.append(Finding(self.key, "MODULE-TOOL-001", "policy", message))
        else:
            self.lines.append(f"SKIP {self.key}: conftest verify (the module has no policy/)")


def _summary(out: dict[str, Any]) -> dict[str, Any]:
    # A scan with resources has "summary"; a scan of none prints the summary alone.
    summary = out.get("summary", out if "results" not in out else None)
    if not isinstance(summary, dict) or not all(isinstance(summary.get(k), int) for k in SUMMARY):
        raise ToolError("checkov printed no summary")
    return summary


def checkov_findings(key: str, result: Result, managed: int) -> list[Finding]:
    """Failed checks, files Checkov could not parse, an empty scan, a skip without a reason."""
    if result.code not in (0, 1):
        raise ToolError(f"checkov ended with code {result.code}: {_tail(result)}")
    try:
        out = json.loads(result.stdout)
    except ValueError as exc:
        raise ToolError("checkov printed no JSON") from exc
    if isinstance(out, list) and len(out) == 1:
        out = out[0]
    if not isinstance(out, dict):
        raise ToolError("checkov printed more than one report")
    summary, results = _summary(out), out.get("results", {})
    if result.code == 1 and summary["failed"] == 0:
        raise ToolError("checkov ended with code 1 without a failed check")
    findings = []

    def add(code: str, path: str, message: str) -> None:
        findings.append(Finding(key, code, path.replace("\\", "/").lstrip("/"), message))

    for check in results.get("failed_checks", []):
        add("MODULE-CHECKOV-001", check["file_path"], f"{check['check_id']} {check['resource']}")
    if summary["failed"] and not results.get("failed_checks"):
        add("MODULE-CHECKOV-001", "", f"{summary['failed']} failed checks")
    for path in results.get("parsing_errors", []) or ([""] if summary["parsing_errors"] else []):
        add("MODULE-CHECKOV-002", path, "Checkov could not parse the file")
    if managed and summary["resource_count"] == 0:
        add("MODULE-CHECKOV-002", "", f"Checkov scanned no resource of {managed}")
    for check in results.get("skipped_checks", []):
        reason = (check.get("check_result") or {}).get("suppress_comment") or ""
        if reason.strip() in NO_REASON:
            add("MODULE-CHECKOV-003", check["file_path"], f"{check['check_id']} has no reason")
    return findings
