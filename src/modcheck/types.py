"""types.yaml lists the resource types of a module, and equals the types in its code."""

from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from modcheck.agent import TYPE_MODES, forbidden_reason
from modcheck.findings import Finding

FILE = "types.yaml"


def _declared(text: str | None) -> tuple[dict[str, list[str]], str]:
    """The lists of types.yaml, or what is wrong with it."""
    if text is None:
        return {}, "the module has no types.yaml"
    try:
        data = YAML(typ="safe", pure=True).load(text)
    except YAMLError as exc:
        return {}, f"not YAML: {' '.join(str(exc).split())}"
    keys = list(data) if isinstance(data, dict) else []
    if not all(isinstance(k, str) for k in keys) or sorted(keys) != sorted(TYPE_MODES):
        return {}, f"the keys must be exactly {', '.join(TYPE_MODES)}"
    for mode in TYPE_MODES:
        types = data[mode]
        if not isinstance(types, list) or not all(isinstance(t, str) for t in types):
            return {}, f"{mode} must be a list of type names"
        if types != sorted(set(types)):
            return {}, f"{mode} must be sorted, without repeats"
    return data, ""


def type_findings(key: str, text: str | None, shown: dict[str, Any]) -> list[Finding]:
    """types.yaml against the resources of tofu show -json -module=., both ways."""
    declared, problem = _declared(text)
    if problem:
        return [Finding(key, "MODULE-TYPES-005", FILE, problem)]
    resources = (shown.get("root_module") or {}).get("resources") or []
    code = {(str(r.get("mode")), str(r.get("type"))) for r in resources if isinstance(r, dict)}
    listed = {(mode, name) for mode in TYPE_MODES for name in declared[mode]}
    findings = [
        Finding(key, "MODULE-TYPES-001", FILE, f"{mode} {name} is in the code, not in the list")
        for mode, name in sorted(code - listed)
    ]
    findings += [
        Finding(key, "MODULE-TYPES-002", FILE, f"{mode} {name} is in the list, not in the code")
        for mode, name in sorted(listed - code)
    ]
    for mode in TYPE_MODES:
        for name in sorted({name for m, name in code | listed if m == mode}):
            if reason := forbidden_reason(mode, name):
                findings.append(Finding(key, "MODULE-TYPES-003", FILE, f"{mode} {name}: {reason}"))
    if declared["ephemeral"]:
        findings.append(Finding(key, "MODULE-TYPES-004", FILE, "ephemeral must stay empty"))
    return findings
