"""Data protection on the HCL of conftest parse, before the first OpenTofu process.

Every resource of a type with data has one lifecycle block with prevent_destroy equal to
the literal true: an expression (var.x) can be false, and modcheck does not evaluate it;
a string is not the literal. A removed block for such a type takes a resource
with data out of the state; the plan check of the tool decides that, never a module.
"""

import re
from typing import Any

from modcheck.blocks import Parsed
from modcheck.findings import Finding

# The resource types that hold data. A module with a new one adds it here, in its review.
WITH_DATA = frozenset({"aws_s3_bucket"})
_PARTS = re.compile(r"[^.\[\]${}\s]+")


def _blocks(value: object) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _protected(resource: object) -> bool:
    lifecycle = resource.get("lifecycle") if isinstance(resource, dict) else None
    if not isinstance(lifecycle, list) or len(lifecycle) != 1:
        return False
    block = lifecycle[0]
    return isinstance(block, dict) and block.get("prevent_destroy") is True


def state_findings(key: str, parsed: Parsed) -> list[Finding]:
    """MODULE-STATE-001 for each resource with data without the literal, -002 for removed."""
    findings = []
    for path, body in sorted(parsed.items()):
        resources = body.get("resource", {})
        if not isinstance(resources, dict):  # never from conftest parse; fail closed
            resources = dict.fromkeys(WITH_DATA)
        for kind in sorted(WITH_DATA & set(resources)):
            named = resources[kind] if isinstance(resources[kind], dict) else {"?": None}
            for name, blocks in sorted(named.items()):
                if not all(_protected(block) for block in _blocks(blocks)):
                    message = f"{kind}.{name} has not one lifecycle with prevent_destroy = true"
                    findings.append(Finding(key, "MODULE-STATE-001", path, message))
        for block in _blocks(body.get("removed", [])):
            source = block.get("from") if isinstance(block, dict) else None
            if not isinstance(source, str) or WITH_DATA & set(_PARTS.findall(source)):
                message = f"removed from {source!r}: a resource with data, or not readable"
                findings.append(Finding(key, "MODULE-STATE-002", path, message))
    return findings
