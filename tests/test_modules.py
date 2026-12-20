"""The modules against the suffix table (docs/conventions.md), the contract with berthkit,
and the shape of the eval scenarios.

The tool tests parse a copy of each module (copy_module, then conftest parse in isolation),
never the module directory itself.
"""

import functools
import json
import re
import shutil
from collections import Counter
from pathlib import Path
from typing import Any, NamedTuple

import pytest
from ruamel.yaml import YAML

from modcheck import agent
from modcheck.blocks import parse
from modcheck.isolation import Isolation
from modcheck.tools import ROOT
from modcheck.workspace import copy_module, select

BASE = "${var.base_name}"
BUCKET = "aws/s3-bucket"
# The interface with berthkit, frozen for the first wave: the design notes, fala-1/architekt.md,
# "Styk A-B"; berthkit computes the values in domain/render/mapping/aws/bucket.py. A copy, not
# an import: berthkit follows the modules (docs/conventions.md, "Bump order").
INPUTS = {  # name: (type, null allowed)
    "bucket_name": ("string", False),
    "bucket_namespace": ("string", False),
    "base_name": ("string", False),
    "versioning": ("bool", False),
    "expire_after_days": ("number", True),
    "noncurrent_expire_after_days": ("number", True),
    "alarm_actions": ("list(string)", False),
}
OUTPUTS = {"bucket_name", "bucket_arn"}
# The fixed protections of the bucket as literals in these blocks (whitespace aside); the
# module has no other block, so none adds, overrides or makes them depend on an input.
ID = "${aws_s3_bucket.this.id}"
ARN = "arn:${data.aws_partition.current.partition}:s3:::${var.bucket_name}"
PAB = ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]
SSE = {"apply_server_side_encryption_by_default": [{"sse_algorithm": "AES256"}]}
LIFECYCLE = [  # dynamic block in a rule, its field in local.lifecycle_rules, days attribute
    ("abort_incomplete_multipart_upload", "abort", "days_after_initiation"),
    ("expiration", "current", "days"),
    ("noncurrent_version_expiration", "noncurrent", "noncurrent_days"),
]
EACH = "${{rule.value.{0} == null ? [] : [rule.value.{0}]}}"
RULE = {"id": "${rule.key}", "status": "Enabled", "filter": [{}]} | {
    "dynamic": {
        block: [{"for_each": EACH.format(key), "content": [{days: f"${{{block}.value}}"}]}]
        for block, key, days in LIFECYCLE
    }
}
FIXED: dict[str, Any] = {
    "aws_s3_bucket.this": {
        "bucket": "${var.bucket_name}",
        "bucket_namespace": "${var.bucket_namespace}",
        "force_destroy": False,
        "lifecycle": [{"prevent_destroy": True}],
    },
    "aws_s3_bucket_ownership_controls.this": {
        "bucket": ID,
        "rule": [{"object_ownership": "BucketOwnerEnforced"}],
    },
    "aws_s3_bucket_public_access_block.this": {"bucket": ID} | dict.fromkeys(PAB, True),
    "aws_s3_bucket_server_side_encryption_configuration.this": {
        "bucket": ID,
        "rule": [SSE | {"blocked_encryption_types": ["SSE-C"]}],
    },
    "aws_s3_bucket_versioning.this": {
        "bucket": ID,
        "count": "${var.versioning ? 1 : 0}",
        "versioning_configuration": [{"status": "Enabled"}],
    },
    "aws_s3_bucket_lifecycle_configuration.this": {
        "bucket": ID,
        "dynamic": {"rule": [{"for_each": "${local.lifecycle_rules}", "content": [RULE]}]},
    },
    "aws_s3_bucket_policy.this": {
        "bucket": ID,
        "depends_on": ["${aws_s3_bucket_public_access_block.this}"],
        "policy": "${data.aws_iam_policy_document.tls_only.json}",
    },
    "data.aws_iam_policy_document.tls_only": {
        "statement": [
            {
                "sid": "DenyInsecureTransport",
                "effect": "Deny",
                "actions": ["s3:*"],
                "resources": [ARN, ARN + "/*"],
                "principals": [{"type": "*", "identifiers": ["*"]}],
                "condition": [
                    {"test": "Bool", "variable": "aws:SecureTransport", "values": ["false"]}
                ],
            }
        ]
    },
    "locals": {
        "lifecycle_rules": '${merge({"abort-incomplete-uploads"={abort=7,current=null,'
        'noncurrent=null}},var.expire_after_days==null?{}:{"expire-current"={abort=null,'
        "current=var.expire_after_days,noncurrent=null}},var.noncurrent_expire_after_days==null"
        '?{}:{"expire-noncurrent"={abort=null,current=null,'
        "noncurrent=var.noncurrent_expire_after_days}},)}"
    },
}
BLOCKS = [*FIXED, "aws_cloudwatch_metric_alarm.size", "aws_cloudwatch_dashboard.this"]
BLOCKS += ["data.aws_partition.current", "data.aws_region.current"]

Resource = tuple[str, str, dict[str, Any]]


class Row(NamedTuple):
    type: str
    attribute: str
    parts: int
    module: str
    suffix: str


def suffix_table() -> list[Row]:
    text = (ROOT / "docs" / "conventions.md").read_text(encoding="utf-8")
    section = text.split("\n## Suffixes\n", 1)[1].split("\n## ", 1)[0]
    rows = []
    for line in section.splitlines():
        if line.startswith("| `"):
            kind, attribute, parts, _, module, suffix = (
                cell.strip().strip("`") for cell in line.split("|")[1:-1]
            )
            rows.append(Row(kind, attribute, int(parts), module, suffix))
    return rows


def table_problems(rows: list[Row]) -> list[str]:
    problems = []
    for row in rows:
        if not re.fullmatch(rf"(-[a-z0-9]+){{{row.parts}}}", row.suffix):
            problems.append(f"{row.suffix}: not {row.parts} parts of [a-z0-9]+")
        if len(row.suffix) > 37:
            problems.append(f"{row.suffix}: longer than 37 characters")
    for kind in {row.type for row in rows}:
        if len({(row.attribute, row.parts) for row in rows if row.type == kind}) > 1:
            problems.append(f"{kind}: more than one name attribute or number of parts")
    for row, count in Counter(rows).items():
        if count > 1:
            problems.append(f"{row.suffix}: twice in the table")
    return problems


def suffix_problems(key: str, resources: list[Resource], rows: list[Row]) -> list[str]:
    table = {(row.type, row.suffix) for row in rows if row.module == key}
    attribute = {row.type: row.attribute for row in rows}
    problems, seen = [], Counter[tuple[str, str]]()
    for kind, name, block in resources:
        if kind not in attribute:
            if "var.base_name" in json.dumps(block):
                problems.append(f"{kind}.{name}: var.base_name in a type outside the table")
            continue
        value = block.get(attribute[kind])
        rest = {k: v for k, v in block.items() if k != attribute[kind]}
        if not isinstance(value, str) or not value.startswith(BASE):
            problems.append(f"{kind}.{name}: {attribute[kind]} does not start with {BASE}")
        elif "var.base_name" in json.dumps(rest):
            problems.append(f"{kind}.{name}: var.base_name outside {attribute[kind]}")
        elif (kind, value.removeprefix(BASE)) not in table:
            problems.append(f"{kind}.{name}: suffix {value.removeprefix(BASE)!r} not in the table")
        else:
            seen[kind, value.removeprefix(BASE)] += 1
    problems += [f"{k[0]} {k[1]}: {n} resources with one suffix" for k, n in seen.items() if n > 1]
    problems += [f"{k[0]} {k[1]}: in the table, not in {key}" for k in sorted(table - set(seen))]
    return problems


def contract_problems(variables: dict[str, Any], outputs: set[str]) -> list[str]:
    problems = []
    if set(variables) != set(INPUTS):
        problems.append(f"inputs {sorted(variables)} are not {sorted(INPUTS)}")
    if outputs != OUTPUTS:
        problems.append(f"outputs {sorted(outputs)} are not {sorted(OUTPUTS)}")
    for name, (kind, nullable) in INPUTS.items():
        block = variables.get(name, {})
        if str(block.get("type", "")).removeprefix("${").removesuffix("}") != kind:
            problems.append(f"{name}: type is not {kind}")
        if {"default", "nullable"} & set(block):
            problems.append(f"{name}: has a default or nullable")
        conditions = json.dumps(block.get("validation", []))
        if (f"var.{name} != null" in conditions) == nullable:
            problems.append(f"{name}: null is {'not ' if nullable else ''}allowed")
    return problems


def protection_problems(resources: list[Resource]) -> list[str]:
    def squeeze(body: object) -> str:
        return re.sub(r"\s|\\n", "", json.dumps(body, sort_keys=True))  # JSON writes \n

    found = sorted(f"{kind}.{name}".removesuffix(".") for kind, name, _ in resources)
    problems = [] if found == sorted(BLOCKS) else [f"blocks {found} are not {sorted(BLOCKS)}"]
    bodies = {f"{kind}.{name}".removesuffix("."): block for kind, name, block in resources}
    return problems + [
        f"{address}: not the fixed body"
        for address, body in FIXED.items()
        if squeeze(bodies.get(address)) != squeeze(body)
    ]


@functools.cache
def _conftest(bin_dir: Path, cache: Path) -> list[str]:
    return agent.verified_tools(bin_dir, cache / "tflint-plugins")["conftest"]


def parsed(
    tool_dirs: tuple[Path, Path], repo: Path, key: str, work: Path
) -> tuple[list[Resource], dict[str, Any], set[str]]:
    """Resources, data sources (data.<type>), locals blocks (locals, ""), variables and outputs
    of the copy of a module, from conftest parse."""
    copied, findings = copy_module(repo, key, work / "copy")
    assert not findings
    code = [name for name in copied if name.endswith(".tf")]
    runner = Isolation(work / "isolation", tool_dirs[1])
    bodies = parse(runner, _conftest(*tool_dirs), work / "copy", code).values()
    resources = [
        (kind if section == "resource" else f"data.{kind}", name, block)
        for body in bodies
        for section in ("resource", "data")
        for kind, named in body.get(section, {}).items()
        for name, blocks in named.items()
        for block in blocks
    ] + [("locals", "", block) for body in bodies for block in body.get("locals", [])]
    variables = {
        name: blocks[0] for body in bodies for name, blocks in body.get("variable", {}).items()
    }
    outputs = {name for body in bodies for name in body.get("output", {})}
    return resources, variables, outputs


def test_the_suffix_table_is_consistent() -> None:
    rows = suffix_table()
    assert {row.module for row in rows} == {BUCKET} and table_problems(rows) == []


@pytest.mark.parametrize(
    "rows",
    [
        [Row("a", "name", 2, BUCKET, "-s3"), Row("a", "name", 1, BUCKET, "-s3x")],
        [Row("a", "name", 2, BUCKET, "-s3-big-size")],  # a part with a hyphen
        [Row("a", "name", 1, BUCKET, "-" + "a" * 37)],
        [Row("a", "name", 1, BUCKET, "-s3"), Row("a", "name", 1, BUCKET, "-s3")],
    ],
)
def test_a_wrong_suffix_table_fails(rows: list[Row]) -> None:
    assert table_problems(rows)


@pytest.mark.tools
def test_every_module_follows_the_table_and_the_bucket_the_contract(
    tool_dirs: tuple[Path, Path], tmp_path: Path
) -> None:
    keys, findings = select(ROOT, [])
    assert {BUCKET, "aws/module-template"} <= set(keys) and not findings
    for index, key in enumerate(keys):
        resources, variables, outputs = parsed(tool_dirs, ROOT, key, tmp_path / str(index))
        problems = suffix_problems(key, resources, suffix_table())
        if key == BUCKET:
            problems += contract_problems(variables, outputs) + protection_problems(resources)
        if key == "aws/module-template":
            assert resources == []  # no derived names, nothing in the table
        assert problems == [], key


ALARM = 'alarm_name          = "${var.base_name}-s3-size"'
DASHBOARD = 'dashboard_name = "${var.base_name}-s3"'
GLOBAL, NONCURRENT = 'var.bucket_namespace == "global"', "noncurrent_version_expiration.value"
ONE = f"{GLOBAL} ? {{ x = {{ abort = null, current = 1, noncurrent = null }} }} : {{}}"
LC = "aws_s3_bucket_lifecycle_configuration.this: not"
CHANGES = {
    "extra input": ("variables.tf", "", 'variable "tags" {\n  type = map(string)\n}\n', "inputs"),
    "changed type": ("variables.tf", "type        = bool", "type = string", "versioning: type"),
    "no null check": (
        "variables.tf",
        "condition     = var.versioning != null",
        "condition = var.versioning || !var.versioning",
        "versioning: null is allowed",
    ),
    "suffix outside the table": ("monitoring.tf", ALARM, ALARM[:-5] + 'bytes"', "'-s3-bytes'"),
    "bare base": ("monitoring.tf", DASHBOARD, "dashboard_name = var.base_name", "suffix ''"),
    "base in a type outside the table": (
        "monitoring.tf",
        "",
        'resource "aws_sns_topic" "x" {\n  name = "${var.base_name}-alerts"\n}\n',
        "aws_sns_topic.x: var.base_name",
    ),
    "two alarms with one suffix": (
        "monitoring.tf",
        "",
        f'resource "aws_cloudwatch_metric_alarm" "x" {{\n  {ALARM}\n}}\n',
        "2 resources with one suffix",
    ),
    "locals": ("monitoring.tf", "", "locals {\n  b = var.base_name\n}\n", "locals.: var.base_name"),
    # bypasses from the security review: b01, b03, b04 and b17
    "b01": ("main.tf", "buckets = true", "buckets = var.versioning", "access_block.this: not"),
    "b03": ("main.tf", "", 'resource "aws_s3_bucket_policy" "x" {\n  policy = "{}"\n}\n', "blocks"),
    "b04": (
        "main.tf",
        "  force_destroy",
        '  policy = "{}"\n  force_destroy',
        "aws_s3_bucket.this: not",
    ),
    "b17": (
        "main.tf",
        "7, current = null",
        "7, current = var.versioning ? null : 1",
        "locals: not",
    ),
    # the lifecycle resource itself, review round 2: c01, c02 and c09
    "c01": ("main.tf", "= local.lifecycle_rules", f"= merge(local.lifecycle_rules, {ONE})", LC),
    "c02": ("main.tf", "= expiration.value", "= expiration.value > 7 ? 1 : expiration.value", LC),
    "c09": ("main.tf", f"= {NONCURRENT}", f"= {GLOBAL} ? 1 : {NONCURRENT}", LC),
}


@pytest.mark.tools
@pytest.mark.parametrize(("file", "old", "new", "expected"), CHANGES.values(), ids=list(CHANGES))
def test_a_changed_bucket_module_fails(
    tool_dirs: tuple[Path, Path], tmp_path: Path, file: str, old: str, new: str, expected: str
) -> None:
    shutil.copytree(ROOT / BUCKET, tmp_path / "repo" / BUCKET)
    path = tmp_path / "repo" / BUCKET / file
    text = path.read_text(encoding="utf-8")
    assert old in text
    text = text.replace(old, new, 1) if old else text + new
    path.write_text(text, encoding="utf-8", newline="\n")
    resources, variables, outputs = parsed(tool_dirs, tmp_path / "repo", BUCKET, tmp_path / "w")
    problems = suffix_problems(BUCKET, resources, suffix_table())
    problems += contract_problems(variables, outputs) + protection_problems(resources)
    assert any(expected in problem for problem in problems), problems


def scenario_problems(path: Path) -> list[str]:
    """id, fixture, intent and expect in each scenario; ids unique. YAML only as safe data."""
    scenarios = YAML(typ="safe", pure=True).load(path.read_text(encoding="utf-8"))
    if not isinstance(scenarios, list) or not scenarios:
        return ["not a list of scenarios"]
    problems = [
        f"scenario {index}: not id, fixture, intent and expect"
        for index, item in enumerate(scenarios)
        if not isinstance(item, dict)
        or {"id", "fixture", "intent", "expect"} - set(item)
        or not all(isinstance(item[k], str) for k in ("id", "fixture", "intent"))
        or not isinstance(item["expect"], dict)
        or not item["expect"]
    ]
    ids = [item.get("id") for item in scenarios if isinstance(item, dict)]
    return problems + (["ids repeat"] if len(ids) != len(set(ids)) else [])


def test_the_eval_scenarios_have_their_shape(tmp_path: Path) -> None:
    path = ROOT / "evals" / "aws" / "s3-bucket.yaml"
    assert scenario_problems(path) == []
    broken = tmp_path / "broken.yaml"
    broken.write_text(
        path.read_text(encoding="utf-8").replace("  expect:", "  other:", 1), encoding="utf-8"
    )
    assert scenario_problems(broken) == ["scenario 0: not id, fixture, intent and expect"]
