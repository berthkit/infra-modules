"""Test files may only plan, and only against a mock or a provider with fake keys.

The default command of a run block is apply, and a real provider would use the credentials
of the host; both are checked on the HCL, before tofu test runs.
"""

import json
from typing import Any

from modcheck.blocks import Parsed
from modcheck.findings import Finding, ToolError

TOP = frozenset(
    {"mock_provider", "override_data", "override_resource", "provider", "run", "variables"}
)
IN_RUN = frozenset(
    {"assert", "command", "expect_failures", "plan_options", "providers", "variables"}
)
IN_MOCK = frozenset({"alias", "mock_data", "mock_resource", "override_data", "override_resource"})
FAKE = "offline"
SKIPS = (
    "skip_credentials_validation",
    "skip_metadata_api_check",
    "skip_region_validation",
    "skip_requesting_account_id",
)
PROVIDER_KEYS = frozenset({"access_key", "alias", "region", "secret_key", *SKIPS})
AWS = "registry.opentofu.org/hashicorp/aws"


def _blocks(body: dict[str, Any], kind: str) -> list[tuple[str, dict[str, Any]]]:
    """(label, body) of each labelled block of this kind; a bad shape gives a label <?>."""
    group = body.get(kind, {})
    if not isinstance(group, dict):
        return [("<?>", {"<?>": group})]
    found = []
    for label, blocks in group.items():
        for block in blocks if isinstance(blocks, list) else [blocks]:
            found.append((label, block if isinstance(block, dict) else {"<?>": block}))
    return found


def _literal(value: object) -> bool:
    """A plain string: no interpolation ${ and no template directive %{."""
    return isinstance(value, str) and "${" not in value and "%{" not in value


def static_findings(key: str, tests: Parsed) -> list[Finding]:
    """Findings on the shape of the test files, before any tool."""
    findings = []
    if not tests:
        findings.append(Finding(key, "MODULE-TEST-001", "tests", "the module has no test file"))
    for path, body in sorted(tests.items()):

        def bad(code: str, message: str, path: str = path) -> None:
            findings.append(Finding(key, code, path, message))

        for name in sorted(set(body) - TOP):
            bad("MODULE-TEST-002", f"{name} is not allowed in a test file")
        runs = _blocks(body, "run")
        if not runs:
            bad("MODULE-TEST-001", "the file has no run block")
        for label, run in runs:
            for name in sorted(set(run) - IN_RUN):
                bad("MODULE-TEST-002", f"run {label}: {name} is not allowed")
            if run.get("command") != "${plan}":
                bad("MODULE-TEST-002", f"run {label} does not say command = plan")
        for label, mock in _blocks(body, "mock_provider"):
            for name in sorted(set(mock) - IN_MOCK):
                bad("MODULE-TEST-002", f"mock_provider {label}: {name} is not allowed")
        for label, provider in _blocks(body, "provider"):
            problems = [f"{name} is not allowed" for name in sorted(set(provider) - PROVIDER_KEYS)]
            if label != "aws":
                problems.append("a provider block is only for hashicorp/aws")
            if provider.get("access_key") != FAKE or provider.get("secret_key") != FAKE:
                problems.append(f'access_key and secret_key must be "{FAKE}"')
            if any(provider.get(flag) is not True for flag in SKIPS):
                problems.append(f"{', '.join(SKIPS)} must be true")
            if any(not _literal(provider[k]) for k in ("alias", "region") if k in provider):
                problems.append("alias and region must be plain strings")
            for problem in problems:
                bad("MODULE-TEST-003", f"provider {label}: {problem}")
    return findings


def coverage_findings(key: str, tests: Parsed, providers: dict[str, Any]) -> list[Finding]:
    """Each provider of the module (provider_config of tofu show) is mocked or faked."""
    findings = []
    for path, body in sorted(tests.items()):
        mocked = {(label, block.get("alias")) for label, block in _blocks(body, "mock_provider")}
        faked = {(label, block.get("alias")) for label, block in _blocks(body, "provider")}
        for config, entry in sorted(providers.items()):
            name, _, alias = config.partition(".")
            address = entry.get("full_name") if isinstance(entry, dict) else None
            wanted = (name, alias or None)
            if wanted in faked and address != AWS:
                message = f"provider {config} ({address}) can only be mocked"
            elif wanted not in mocked | faked:
                message = f"provider {config} ({address}) has no mock_provider and no fake keys"
            else:
                continue
            findings.append(Finding(key, "MODULE-TEST-003", path, message))
    return findings


def run_count(tests: Parsed) -> int:
    return sum(len(_blocks(body, "run")) for body in tests.values())


def _messages(stdout: str) -> list[dict[str, Any]]:
    """The JSON lines of tofu test -json."""
    messages = []
    for line in filter(str.strip, stdout.splitlines()):
        try:
            message = json.loads(line)
        except ValueError as exc:
            raise ToolError("tofu test -json printed a line that is not JSON") from exc
        messages.append(message if isinstance(message, dict) else {})
    return messages


def passed_runs(stdout: str) -> int:
    """Passed runs in the JSON lines of tofu test; a run that did not pass is not counted."""
    passed = set()
    for message in _messages(stdout):
        run = message.get("test_run") if message.get("type") == "test_run" else None
        if isinstance(run, dict) and run.get("status") == "pass":
            passed.add((run.get("path"), run.get("run")))
    return len(passed)


def error_diagnostics(stdout: str) -> str:
    """File, summary and detail of each error of tofu test -json; no time stamps."""
    found = []
    for message in _messages(stdout):
        diagnostic = message.get("diagnostic")
        if message.get("@level") != "error" or not isinstance(diagnostic, dict):
            continue
        where = diagnostic.get("range")
        file = str(where.get("filename") or "") if isinstance(where, dict) else ""
        parts = (file.replace("\\", "/"), diagnostic.get("summary"), diagnostic.get("detail"))
        found.append(": ".join(" ".join(str(part).split()) for part in parts if part))
    return "; ".join(found)


def plan_lines(stdout: str) -> list[tuple[str, object]]:
    """(test file with /, test_plan) of each test_plan line of tofu test -json -verbose."""
    return [
        (str(message.get("@testfile")).replace("\\", "/"), message.get("test_plan"))
        for message in _messages(stdout)
        if message.get("type") == "test_plan"
    ]
