"""modcheck prepare | check: the offline checks of every module, the same here and in CI.

Order for each module: the copy with the allow list of files, conftest parse of exactly
the copied files, the allow list of blocks, data protection, the shape of the test files,
the IAM rules on the code; only then the first OpenTofu process (tofu show) and the tools,
with the IAM check of the planned documents after tofu test. Before any module, check
reads the AWS service reference of prepare. Exit codes: 0 every step of every module ran
and passed, 1 an error (a tool, a timeout, an argument, an empty selection, no service
reference), 2 findings.
"""

import argparse
import json
import tempfile
from collections.abc import Sequence
from pathlib import Path

from modcheck.agent import current_platform, verified_tools
from modcheck.blocks import ParseFailed, block_findings, parse
from modcheck.findings import Finding, ToolError, escape
from modcheck.functions import text_findings
from modcheck.iam import SERVICES, code_findings, iam_findings, unclassified
from modcheck.isolation import Isolation, Runner
from modcheck.reference import DIRECTORY, Reference, fetch, load, outside
from modcheck.state import state_findings
from modcheck.steps import Steps
from modcheck.tftest import coverage_findings, run_count, static_findings
from modcheck.tools import (
    BUILTIN,
    PROVIDERS_LOCK,
    ROOT,
    build_mirror,
    check_mirror,
    check_opa,
    trimmed_lock,
)
from modcheck.types import FILE, type_findings
from modcheck.workspace import UsageError, copy_module, select


def check_module(
    runner: Runner,
    tools: dict[str, list[str]],
    repo: Path,
    key: str,
    work: Path,
    reference: Reference,
) -> tuple[list[str], list[Finding]]:
    """The report lines and findings of one module."""
    copy, neutral = work / "module", work / "neutral"
    neutral.mkdir(parents=True)
    copied, findings = copy_module(repo, key, copy)
    if findings:
        return [], findings
    code = [name for name in copied if name.endswith(".tf")]
    tests = [name for name in copied if name.startswith("tests/")]
    try:
        parsed = parse(runner, tools["conftest"], copy, [*code, *tests])
    except ParseFailed as exc:
        return [], [Finding(key, "MODULE-BLOCK-001", "", f"conftest parse failed: {exc}")]
    test_files = {name: parsed[name] for name in tests}
    code_files = {name: parsed[name] for name in code}
    findings = block_findings(key, code_files) + state_findings(key, code_files)
    findings += static_findings(key, test_files) + text_findings(key, copy, [*code, *tests])
    findings += unclassified(key, code_files)
    # The literals of aws_iam_policy_document: before any OpenTofu process, but its findings
    # stop nothing, so tofu test still plans the documents (Z1.4.1c, D12, WA5).
    documents, written = code_findings(key, reference, code_files)
    if findings:
        return [], findings + written
    # The first OpenTofu process: the copy holds only allowed files and blocks.
    show = runner.run([*tools["tofu"], "show", "-json", "-module=."], copy, 120.0)
    try:
        shown = json.loads(show.stdout) if show.code == 0 else None
    except ValueError:
        shown = None
    if not isinstance(shown, dict):
        raise ToolError(f"tofu show -json -module=. ended with code {show.code}: {show.stderr}")
    providers = shown.get("provider_config") or {}
    types = (copy / FILE).read_bytes().decode("utf-8", "replace") if FILE in copied else None
    findings = coverage_findings(key, test_files, providers) + type_findings(key, types, shown)
    if findings:
        return [], findings + written
    needed = {entry.get("full_name", "") for entry in providers.values()}
    lock = trimmed_lock(PROVIDERS_LOCK.read_text(encoding="utf-8"), needed)
    if any(not address.startswith(BUILTIN) for address in needed):
        (copy / ".terraform.lock.hcl").write_text(lock, encoding="utf-8", newline="\n")
    resources = (shown.get("root_module") or {}).get("resources") or []
    managed = sum(1 for resource in resources if resource.get("mode") == "managed")

    def iam(stdout: str) -> tuple[str, list[Finding]]:
        checked, found = iam_findings(key, reference, code_files, test_files, stdout)
        return f"iam {checked} documents checked, {documents} policy documents in code", found

    steps = Steps(runner, tools, key)
    steps.all(copy, neutral, run_count(test_files), managed, iam)
    return steps.lines, written + steps.findings


def check(bin_dir: Path, cache: Path, repo: Path, keys: Sequence[str]) -> int:
    outside(cache, ROOT, repo)
    tools = verified_tools(bin_dir, cache / "tflint-plugins")
    check_mirror(cache, current_platform())
    # Before the selection and any module: no module is checked without it (offline).
    reference = load(cache, SERVICES)
    modules, findings = select(repo, keys)
    lines, errors = [], []
    with tempfile.TemporaryDirectory(prefix="modcheck-", ignore_cleanup_errors=True) as tmp:
        work = Path(tmp)
        runner = Isolation(work / "isolation", cache)
        (work / "neutral").mkdir()
        check_opa(runner, tools["conftest"], work / "neutral")
        for index, key in enumerate(modules):
            try:
                more, found = check_module(runner, tools, repo, key, work / str(index), reference)
            except ToolError as exc:
                errors.append(f"ERROR {key}: {exc}")
                continue
            lines += more
            findings += found
    for line in [*reference.sources, *lines, *(f.line() for f in sorted(findings)), *errors]:
        print(escape(line))
    print(f"modcheck: {len(modules)} modules, {len(findings)} findings, {len(errors)} errors")
    return 1 if errors else 2 if findings else 0


def prepare(bin_dir: Path, cache: Path) -> int:
    outside(cache, ROOT)
    tools = verified_tools(bin_dir, cache / "tflint-plugins")
    with tempfile.TemporaryDirectory(prefix="modcheck-", ignore_cleanup_errors=True) as tmp:
        work = Path(tmp)
        online = Isolation(work / "online", cache, offline=False)
        build_mirror(online, tools["tofu"], cache, work / "providers", current_platform())
        (work / "neutral").mkdir()
        check_opa(Isolation(work / "offline", cache), tools["conftest"], work / "neutral")
    fetch(cache, SERVICES)  # the network: one fixed AWS host, no credentials
    mirror, folder = cache / "mirror", cache / DIRECTORY
    print(f"modcheck: tools match the lock, mirror in {mirror}, service reference in {folder}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="modcheck", description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("prepare", "check"):
        command = commands.add_parser(name)
        command.add_argument("--bin-dir", type=Path, required=True, help="the pinned tools")
        command.add_argument(
            "--cache", type=Path, required=True, help="mirror, plugins, service reference"
        )
    commands.choices["check"].add_argument("--repo", type=Path, default=ROOT)
    commands.choices["check"].add_argument("modules", nargs="*", help="<aws|scaleway>/<name>")
    args = parser.parse_args(argv)
    cache = args.cache.resolve()
    try:
        if args.command == "prepare":
            return prepare(args.bin_dir.resolve(), cache)
        return check(args.bin_dir.resolve(), cache, args.repo, args.modules)
    except (ToolError, UsageError) as exc:
        print(escape(f"ERROR: {exc}"))
        return 1
