"""The allow list of blocks, on the HCL of conftest parse: nothing else reaches OpenTofu.

A block outside the list can run a command (terraform { encryption }), configure a backend
or a provider, or fetch a module; a provisioner or connection runs commands. The list
rejects all of them before the first OpenTofu process, and every block nobody thought of.
"""

import json
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

from modcheck.findings import Finding, ToolError
from modcheck.isolation import Runner

TOP = frozenset(
    {"check", "data", "locals", "moved", "output", "removed", "resource", "terraform", "variable"}
)
IN_TERRAFORM = frozenset({"required_providers", "required_version"})
NEVER = frozenset({"connection", "provisioner"})
PARSE_TIMEOUT = 60.0

Parsed = dict[str, dict[str, Any]]


def parse(runner: Runner, conftest: Sequence[str], copy: Path, files: Sequence[str]) -> Parsed:
    """The HCL of exactly these files, as JSON. A file without a result is a finding."""
    if not files:
        return {}
    result = runner.run([*conftest, "parse", "--parser", "hcl2", *files], copy, PARSE_TIMEOUT)
    if result.code != 0:
        raise ParseFailed(result.stderr.strip() or result.stdout.strip())
    try:
        data = json.loads(result.stdout)
    except ValueError as exc:
        raise ToolError("conftest parse printed no JSON") from exc
    parsed = {files[0]: data} if len(files) == 1 else data
    if not isinstance(parsed, dict) or sorted(parsed) != sorted(files):
        raise ParseFailed("the result does not name each file once")
    if not all(isinstance(body, dict) for body in parsed.values()):
        raise ParseFailed("a file is not a body of blocks")
    return parsed


class ParseFailed(Exception):
    """conftest parse rejected a file: a finding, because OpenTofu might read it otherwise."""


def block_findings(key: str, parsed: Parsed) -> list[Finding]:
    findings = []
    for path, body in sorted(parsed.items()):

        def bad(message: str, path: str = path) -> None:
            findings.append(Finding(key, "MODULE-BLOCK-001", path, message))

        for name in sorted(set(body) - TOP):
            bad(f"{name} is not allowed at the top level")
        terraform = body.get("terraform", [])
        for block in terraform if isinstance(terraform, list) else [terraform]:
            names = set(block) if isinstance(block, dict) else {"<not a block>"}
            for name in sorted(names - IN_TERRAFORM):
                bad(f"terraform.{name} is not allowed")
        for where in sorted(set(_never(body, ""))):
            bad(f"{where} is not allowed")
    return findings


def _never(value: object, where: str) -> Iterator[str]:
    """Each provisioner or connection, in any block at any depth."""
    if isinstance(value, dict):
        for name, inner in value.items():
            path = f"{where}.{name}" if where else str(name)
            if name in NEVER:
                yield path
            yield from _never(inner, path)
    elif isinstance(value, list):
        for inner in value:
            yield from _never(inner, where)
