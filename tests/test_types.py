from typing import Any

import pytest

from modcheck.types import type_findings

TYPES = "# a comment\nmanaged: [aws_s3_bucket]\ndata: [aws_partition, aws_region]\nephemeral: []\n"
EMPTY = "managed: []\ndata: []\nephemeral: []\n"
AT = "aws/m1/types.yaml: "


def shown(*types: str) -> dict[str, Any]:
    """tofu show -json -module=.: a data source of a check block is a data resource too."""
    resources = [dict(zip(("mode", "type"), t.split(), strict=True)) for t in types]
    return {"root_module": {"resources": resources}}


GOOD = shown("managed aws_s3_bucket", "data aws_partition", "data aws_region", "data aws_region")


def test_a_list_equal_to_the_code_passes() -> None:
    assert type_findings("aws/m1", TYPES, GOOD) == []
    assert type_findings("aws/m1", EMPTY, {"root_module": {}}) == []


@pytest.mark.parametrize(
    ("text", "code", "lines"),
    [
        (
            TYPES,
            [
                *GOOD["root_module"]["resources"],
                {"mode": "managed", "type": "aws_s3_bucket_policy"},
            ],
            [
                "MODULE-TYPES-001 " + AT + "managed aws_s3_bucket_policy is in the code, not in "
                "the list. Add the type to types.yaml, or remove it from the code."
            ],
        ),
        (
            TYPES,
            GOOD["root_module"]["resources"][1:],
            [
                "MODULE-TYPES-002 " + AT + "managed aws_s3_bucket is in the list, not in the code."
                " Remove the type from types.yaml, or use it in the code."
            ],
        ),
        (
            EMPTY.replace("ephemeral: []", "ephemeral: [aws_secretsmanager_random_password]"),
            [{"mode": "ephemeral", "type": "aws_secretsmanager_random_password"}],
            [
                "MODULE-TYPES-004 " + AT + "ephemeral must stay empty. Keep ephemeral empty; no "
                "module may use ephemeral types yet."
            ],
        ),
    ],
)
def test_the_list_and_the_code_differ(text: str, code: list[Any], lines: list[str]) -> None:
    findings = type_findings("aws/m1", text, {"root_module": {"resources": code}})
    assert [f.line() for f in findings] == lines


@pytest.mark.parametrize(
    "forbidden",
    ["data terraform_remote_state", "data http", "data external", "managed scaleway_iam_api_key"],
)
def test_a_forbidden_type_fails_listed_or_not(forbidden: str) -> None:
    mode, name = forbidden.split()
    listed = EMPTY.replace(f"{mode}: []", f"{mode}: [{name}]")
    [finding] = type_findings("aws/m1", listed, shown(forbidden))
    assert finding.line().startswith(f"MODULE-TYPES-003 {AT}{forbidden}: ")
    assert finding.line().endswith(". Use another type; no module may use this one.")
    codes = [f.code for f in type_findings("aws/m1", EMPTY, shown(forbidden))]
    assert codes == ["MODULE-TYPES-001", "MODULE-TYPES-003"]


@pytest.mark.parametrize(
    ("text", "problem"),
    [
        (None, "the module has no types.yaml"),
        ("managed: [", "not YAML: "),
        ("managed: []\nmanaged: []\ndata: []\nephemeral: []\n", "not YAML: "),
        ("- managed\n", "the keys must be exactly managed, data, ephemeral"),
        ("managed: []\ndata: []\n", "the keys must be exactly managed, data, ephemeral"),
        (EMPTY + "other: []\n", "the keys must be exactly managed, data, ephemeral"),
        (EMPTY + "1: []\n", "the keys must be exactly managed, data, ephemeral"),
        ("? [a]\n: []\n" + EMPTY, "the keys must be exactly managed, data, ephemeral"),
        (EMPTY.replace("data: []", "data: aws_region"), "data must be a list of type names"),
        (EMPTY.replace("data: []", "data: [1]"), "data must be a list of type names"),
        (EMPTY.replace("data: []", "data: [b, a]"), "data must be sorted, without repeats"),
        (EMPTY.replace("data: []", "data: [a, a]"), "data must be sorted, without repeats"),
    ],
)
def test_a_wrong_types_file_fails(text: str | None, problem: str) -> None:
    [finding] = type_findings("aws/m1", text, GOOD)
    assert finding.line().startswith(f"MODULE-TYPES-005 {AT}{problem}")
    assert finding.line().endswith(". Write types.yaml as in docs/conventions.md, Resource types.")
