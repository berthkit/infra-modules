"""MODULE-STATE-001 and -002 on bodies in the shape of conftest parse --parser hcl2 (PF5, PF9)."""

from typing import Any

import pytest

from modcheck.state import WITH_DATA, state_findings

PROTECTED = {"bucket": "x", "lifecycle": [{"prevent_destroy": True}]}


def bucket(*blocks: dict[str, Any]) -> dict[str, Any]:
    return {"resource": {"aws_s3_bucket": {"this": list(blocks)}}}


def codes(body: dict[str, Any]) -> list[tuple[str, str]]:
    return [(f.code, f.path) for f in state_findings("aws/m", {"main.tf": body})]


def test_a_literal_true_passes() -> None:
    assert codes(bucket(PROTECTED)) == []


@pytest.mark.parametrize(
    "lifecycle",
    [
        None,  # no lifecycle block
        [{"create_before_destroy": True}],
        [{"prevent_destroy": False}],
        [{"prevent_destroy": "${var.protect}"}],  # an expression: it can be false
        [{"prevent_destroy": "true"}],  # a string, not the literal
        [{"prevent_destroy": 1}],
        [{"prevent_destroy": True}, {"prevent_destroy": False}],  # two blocks
        [{"prevent_destroy": True}, {"prevent_destroy": True}],
        {"prevent_destroy": True},  # not a list of blocks
    ],
)
def test_a_resource_with_data_without_the_literal_is_a_finding(lifecycle: Any) -> None:
    body = {"bucket": "x"} if lifecycle is None else {"bucket": "x", "lifecycle": lifecycle}
    assert codes(bucket(body)) == [("MODULE-STATE-001", "main.tf")]


@pytest.mark.parametrize("resources", [["x"], {"aws_s3_bucket": [PROTECTED]}])
def test_a_shape_that_cannot_be_read_is_a_finding(resources: object) -> None:
    assert codes({"resource": resources}) == [("MODULE-STATE-001", "main.tf")]


def test_each_resource_with_data_is_checked() -> None:
    body = {"resource": {"aws_s3_bucket": {"a": [PROTECTED], "b": [{"bucket": "y"}]}}}
    [finding] = state_findings("aws/m", {"main.tf": body})
    assert "aws_s3_bucket.b" in finding.message and finding.line().endswith(
        "(docs/conventions.md, Data protection)."
    )


@pytest.mark.parametrize(
    "source", ["${aws_s3_bucket.this}", "${module.x.aws_s3_bucket.this[0]}", "aws_s3_bucket.a"]
)
def test_removed_for_a_type_with_data_is_a_finding(source: str) -> None:
    body = {"removed": [{"from": source, "lifecycle": [{"destroy": False}]}]}
    assert codes(body) == [("MODULE-STATE-002", "main.tf")]


@pytest.mark.parametrize("source", [None, ["${aws_s3_bucket.this}"]])
def test_a_removed_block_that_cannot_be_read_is_a_finding(source: object) -> None:
    assert codes({"removed": [{"from": source}]}) == [("MODULE-STATE-002", "main.tf")]


def test_other_types_and_removed_blocks_pass() -> None:
    body = {
        "resource": {"aws_s3_bucket_policy": {"this": [{"bucket": "x"}]}},
        "removed": [{"from": "${aws_s3_bucket_policy.this}"}],
        "data": {"aws_s3_bucket": {"this": [{"bucket": "x"}]}},
    }
    assert codes(body) == []
    assert codes({}) == []  # aws/module-template: no resource, no finding


def test_the_list_of_types_with_data() -> None:
    assert "aws_s3_bucket" in WITH_DATA
    assert all(name.startswith(("aws_", "scaleway_")) for name in WITH_DATA)


def test_every_file_every_block_and_every_removed_block_is_checked() -> None:
    removed = {"removed": [{"from": "${aws_s3_bucket_policy.this}"}, {"from": "aws_s3_bucket.a"}]}
    files = {"a.tf": {}, "main.tf": bucket(PROTECTED, {"bucket": "y"}), "z.tf": removed}
    found = [(f.code, f.path) for f in state_findings("aws/m", files)]
    assert found == [("MODULE-STATE-001", "main.tf"), ("MODULE-STATE-002", "z.tf")]
