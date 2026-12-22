"""Actions and condition keys of IAM policies against the AWS service reference (ADR-041).

Two ways, each with its own findings. In the code, before the first OpenTofu process:
every block data "aws_iam_policy_document" has literal actions, not_actions, effect and
condition variables, without dynamic statement or condition, and each literal is in the
reference. In the plan: each attribute of POLICY_ATTRIBUTES set in the code, read from the
test_plan lines of tofu test -verbose of the real test files (provider "aws", no mock, no
override), checked when known and a finding whenever it cannot be seen (Z1.4.1c, table D2).
"""

import re
from collections.abc import Iterator
from typing import Any

from modcheck.blocks import Parsed
from modcheck.findings import Finding
from modcheck.reference import Reference, loads
from modcheck.tftest import plan_lines

# The service prefixes whose files modcheck prepare fetches; an action or a condition key
# with another prefix is a finding. A module adds one in its review by Security (the index
# of the service reference, https://servicereference.us-east-1.amazonaws.com/, 2026-12-21).
SERVICES: tuple[str, ...] = ("s3",)
# Each managed type aws_* of a module -> its top-level attributes that hold a policy
# document, empty for none (hashicorp/aws 6.74.0, tofu providers schema -json of the mirror
# of prepare, read 2026-12-21; block_public_policy is a flag). A module with a new type adds
# it in its review. A type with a policy in a nested block (aws_iam_role.inline_policy)
# needs code that reads that block: never add it with its top-level attributes alone.
POLICY_ATTRIBUTES: dict[str, tuple[str, ...]] = {
    "aws_cloudwatch_dashboard": (),
    "aws_cloudwatch_metric_alarm": (),
    "aws_s3_bucket": ("policy",),  # optional and computed by the provider
    "aws_s3_bucket_lifecycle_configuration": (),
    "aws_s3_bucket_ownership_controls": (),
    "aws_s3_bucket_policy": ("policy",),
    "aws_s3_bucket_public_access_block": (),
    "aws_s3_bucket_server_side_encryption_configuration": (),
    "aws_s3_bucket_versioning": (),
}
# Condition keys outside the reference, in lower case, each reviewed by Security (for
# example the claims of an OIDC provider); none yet (Z1.4.1c, D6).
EXTRA_CONDITION_KEYS: frozenset[str] = frozenset()

_ACTION = re.compile(r"[A-Za-z0-9-]+:[A-Za-z0-9*?]{1,128}")
_KEY = re.compile(r"[A-Za-z0-9.-]+:[A-Za-z0-9._:/=+@-]{1,128}")
_TEMPLATE = re.compile(r"\$\{[^}]*\}|<[^>]*>")  # ${TagKey}, <key>: one character or more
STATEMENT = frozenset(
    {"Sid", "Effect", "Principal", "NotPrincipal", "Action", "NotAction", "Resource"}
    | {"NotResource", "Condition"}
)
DOCUMENT = "aws_iam_policy_document"


def _wildcard(pattern: str, name: str) -> bool:
    """* and ? of IAM over the whole name, in O(len(pattern) * len(name)), no regex."""
    p = n = 0
    star, mark = -1, 0
    while n < len(name):
        if p < len(pattern) and pattern[p] in ("?", name[n]):
            p, n = p + 1, n + 1
        elif p < len(pattern) and pattern[p] == "*":
            star, mark, p = p, n, p + 1
        elif star >= 0:
            p, mark = star + 1, mark + 1
            n = mark
        else:
            return False
    return pattern[p:].strip("*") == ""


def action_problem(reference: Reference, action: object) -> str | None:
    """Why an action is not in the reference: the raw value is ASCII first, then lower case."""
    if not isinstance(action, str) or not _ACTION.fullmatch(action):
        return f"action {action!r} is not <service>:<name> of ASCII letters, digits, * and ?"
    prefix, _, name = action.lower().partition(":")
    if prefix not in reference.actions:
        return f"action {action} has a service prefix outside SERVICES"
    if not any(_wildcard(name, known) for known in reference.actions[prefix]):
        return f"action {action} is not in the service reference"
    return None


def _key_matches(name: str, key: str) -> bool:
    pattern = ".+".join(re.escape(part) for part in _TEMPLATE.split(name.lower()))
    return re.fullmatch(pattern, key, re.ASCII | re.DOTALL) is not None


def key_problem(reference: Reference, key: object) -> str | None:
    """aws: keys from the global file or a service file, <prefix>: from that service."""
    if not isinstance(key, str) or not _KEY.fullmatch(key):
        return f"condition key {key!r} is not <prefix>:<name> of ASCII"
    lower = key.lower()
    prefix = lower.partition(":")[0]
    if prefix == "aws":
        names = [name for group in reference.keys.values() for name in group]
    else:
        names = list(reference.keys.get(prefix, ())) if prefix in reference.actions else []
    if lower in EXTRA_CONDITION_KEYS or any(_key_matches(name, lower) for name in names):
        return None
    return f"condition key {key} is not in the service reference"


def _statement(reference: Reference, statement: dict[str, Any]) -> list[str] | None:
    """The problems of one statement of a JSON document; None for another shape (W4)."""
    field = "Action" if "Action" in statement else "NotAction"
    actions = statement.get(field)
    actions = [actions] if isinstance(actions, str) else actions
    condition = statement.get("Condition", {})
    if (
        not set(statement) <= STATEMENT
        or ("Action" in statement) == ("NotAction" in statement)
        or statement.get("Effect") not in ("Allow", "Deny")
        or not isinstance(actions, list)
        or not actions
        or not all(isinstance(action, str) and action for action in actions)
        or not isinstance(condition, dict)
        or not all(isinstance(keys, dict) for keys in condition.values())
    ):
        return None
    problems = [p for action in actions if (p := action_problem(reference, action))]
    problems += [p for keys in condition.values() for k in keys if (p := key_problem(reference, k))]
    if field == "NotAction" and statement["Effect"] == "Allow":
        problems.append("Allow with NotAction allows the actions of every service")
    return problems


def document_problems(reference: Reference, text: object) -> list[str] | None:
    """The problems of a policy document; None when it is not a document of this shape."""
    try:
        document = loads(text) if isinstance(text, str) else None
    except ValueError:
        return None
    if not isinstance(document, dict) or not set(document) <= {"Version", "Id", "Statement"}:
        return None
    statements = document.get("Statement")
    statements = [statements] if isinstance(statements, dict) else statements
    if not isinstance(statements, list) or not statements:
        return None
    found = [_statement(reference, s) if isinstance(s, dict) else None for s in statements]
    return None if None in found else [p for problems in found for p in problems or []]


def _blocks(value: object) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _named(body: dict[str, Any], kind: str, kind_type: str) -> Iterator[tuple[str, Any]]:
    """(name, body, None for another shape) of each block <kind> "<kind_type>" "<name>"."""
    group = body.get(kind) or {}
    group = group.get(kind_type, {}) if isinstance(group, dict) else None
    if not isinstance(group, dict):
        yield "?", None
        return
    for name, blocks in sorted(group.items()):
        yield name, blocks[0] if isinstance(blocks, list) and len(blocks) == 1 else None


def unclassified(key: str, code_files: Parsed) -> list[Finding]:
    """MODULE-IAM-003 for each type aws_* of the code without an entry in POLICY_ATTRIBUTES."""
    findings = []
    for path, body in sorted(code_files.items()):
        resources = body.get("resource") or {}
        for kind in sorted(resources if isinstance(resources, dict) else {"?": None}):
            if kind.startswith("aws_") and kind not in POLICY_ATTRIBUTES:
                message = f"managed {kind} has no entry in POLICY_ATTRIBUTES"
                findings.append(Finding(key, "MODULE-IAM-003", path, message))
    return findings


def _static(reference: Reference, block: object) -> Iterator[tuple[str, str]]:
    """(code, message) of the rule on the literals of one aws_iam_policy_document (D12)."""
    literal = "MODULE-IAM-004"
    dynamic = block.get("dynamic", {}) if isinstance(block, dict) else None
    statements = block.get("statement", []) if isinstance(block, dict) else None
    if not isinstance(dynamic, dict) or "statement" in dynamic:
        yield literal, "a dynamic statement, or a block that is not readable"
    if not isinstance(statements, list) or not all(isinstance(s, dict) for s in statements):
        yield literal, "statement is not a list of blocks"
        return
    for statement in statements:
        dynamic = statement.get("dynamic", {})
        if not isinstance(dynamic, dict) or "condition" in dynamic:
            yield literal, "a dynamic condition"
        effect = statement.get("effect", "Allow")
        if effect not in ("Allow", "Deny"):
            yield literal, "effect is not the literal Allow or Deny"
        for field in ("actions", "not_actions"):
            values = statement.get(field, [])
            if not isinstance(values, list) or not all(_literal(v) for v in values):
                yield literal, f"{field} is not a list of literals"
                continue
            for value in values:
                if problem := action_problem(reference, value):
                    yield "MODULE-IAM-001", problem
        if "not_actions" in statement and effect != "Deny":
            yield "MODULE-IAM-001", "Allow with not_actions allows the actions of every service"
        conditions = statement.get("condition", [])
        for condition in conditions if isinstance(conditions, list) else [None]:
            variable = condition.get("variable") if isinstance(condition, dict) else None
            if not _literal(variable):
                yield literal, "a condition variable is not a literal"
            elif problem := key_problem(reference, variable):
                yield "MODULE-IAM-001", problem


def _literal(value: object) -> bool:
    return isinstance(value, str) and "${" not in value and "%{" not in value


def code_findings(key: str, reference: Reference, code_files: Parsed) -> tuple[int, list[Finding]]:
    """The number of aws_iam_policy_document blocks and the findings of the rule D12."""
    count, findings = 0, []
    for path, body in sorted(code_files.items()):
        for name, block in _named(body, "data", DOCUMENT):
            count += 1
            for code, message in _static(reference, block):
                findings.append(Finding(key, code, path, f"data.{DOCUMENT}.{name}: {message}"))
    return count, sorted(set(findings))


def _has(value: object, names: set[str]) -> bool:
    if isinstance(value, dict):
        return any(k in names or _has(v, names) for k, v in value.items())
    return isinstance(value, list) and any(_has(v, names) for v in value)


def real_files(test_files: Parsed) -> set[str]:
    """Test files with provider "aws" and no mock_provider or override_* at any level (W1)."""
    fakes = {"mock_provider", "override_data", "override_resource"}
    return {
        path
        for path, body in test_files.items()
        if isinstance(body.get("provider"), dict) and "aws" in body["provider"]
        if not _has(body, fakes)
    }


def _set_in_code(code_files: Parsed) -> dict[tuple[str, str], frozenset[str] | None]:
    """(type, name) -> the classified attributes its block sets, as keys present even with
    null (W19); None when the block is not one object (W20) or is in two files (S-B2)."""
    found: dict[tuple[str, str], frozenset[str] | None] = {}
    for body in code_files.values():
        for kind, attributes in POLICY_ATTRIBUTES.items():
            for name, block in _named(body, "resource", kind) if attributes else ():
                keys = set(block) if isinstance(block, dict) and (kind, name) not in found else None
                found[kind, name] = None if keys is None else frozenset(keys & set(attributes))
    return found


def iam_findings(
    key: str, reference: Reference, code_files: Parsed, test_files: Parsed, stdout: str
) -> tuple[int, list[Finding]]:
    """The documents planned by the real test files after a passed tofu test (table D2)."""
    code, real = _set_in_code(code_files), real_files(test_files)
    planned: dict[tuple[str, str, str], bool] = {}  # (type, name, attribute) -> any document
    checked, findings = set(), []

    def bad(path: str, message: str, code: str = "MODULE-IAM-002") -> None:
        findings.append(Finding(key, code, path, message))

    for path, plan in plan_lines(stdout):
        changes = plan.get("resource_changes", []) if isinstance(plan, dict) else None
        if path not in real:
            continue
        if not isinstance(changes, list):
            bad(path, "a test_plan line of tofu test -verbose is not readable")
            continue
        for change in changes:
            if not isinstance(change, dict) or not isinstance(change.get("change"), dict):
                bad(path, "a resource change of tofu test -verbose is not readable")
                continue
            kind, name, where = (str(change.get(k)) for k in ("type", "name", "address"))
            if change.get("mode") != "managed" or not POLICY_ATTRIBUTES.get(kind, ()):
                continue
            after, unknown = change["change"].get("after"), change["change"].get("after_unknown")
            settable = code.get((kind, name))
            if after is None:  # deleted: no document
                continue
            if settable is None or not isinstance(after, dict) or not isinstance(unknown, dict):
                bad(path, f"{where} is planned, but its block in the code is not readable")
                continue

            for attribute in POLICY_ATTRIBUTES[kind]:
                pair, text = (kind, name, attribute), after.get(attribute)
                if attribute not in after and unknown.get(attribute) is not True:
                    bad(path, f"{where} {attribute} is in neither after nor after_unknown")
                elif attribute not in settable:
                    continue  # a value of the provider, not of the module (row 4)
                elif unknown.get(attribute) is True:
                    bad(path, f"{where} {attribute} is not known at plan time")
                elif (problems := document_problems(reference, text)) is not None:
                    planned[pair] = True
                    checked.add(pair)
                    for problem in problems:
                        bad(path, f"{where} {attribute}: {problem}", "MODULE-IAM-001")
                elif text is None:
                    planned.setdefault(pair, False)  # this instance has no document (row 3)
                else:
                    bad(path, f"{where} {attribute} is not a policy document of this shape")

    for (kind, name), attributes in sorted(code.items()):
        for attribute in sorted(attributes or ()):
            if not planned.get((kind, name, attribute)):
                state = "null in every run" if (kind, name, attribute) in planned else "never"
                message = f"{kind}.{name} {attribute} is set in the code, but planned {state}"
                bad("", f"{message} by a test file with the aws provider")
    documents = sum(1 for body in code_files.values() for _ in _named(body, "data", DOCUMENT))
    if documents and not checked:
        bad("", f"{documents} {DOCUMENT} blocks, and no planned document was checked")
    return len(checked), sorted(set(findings))
