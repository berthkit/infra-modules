"""The IAM check on a fake service fakesvc: matching, the shape of a document, rule D12 and
the planned documents of table D2 (Z1.4.1c). No network, no tool."""

import json
import re
import time
from typing import Any

import pytest

from modcheck import iam
from modcheck.iam import action_problem, document_problems, key_problem
from modcheck.reference import GLOBAL, Reference

REFERENCE = Reference(
    {"fakesvc": frozenset({"dothing", "getthing", "listthings"})},
    {
        "fakesvc": ("fakesvc:Mode", "fakesvc:Tag/${TagKey}", "fakesvc:Obj/<key>"),
        GLOBAL: ("aws:SecureTransport", "aws:RequestTag/${TagKey}"),
    },
    (),
)
GOOD_ACTIONS = ["fakesvc:DoThing", "FakeSvc:dothing", "fakesvc:Do*", "fakesvc:*", "fakesvc:?oThing"]
BAD_ACTIONS = [
    "*",
    "fake*:Do*",
    "fakesvc:Nope*",
    "fakesvc:Do",  # the whole name, not a part of it
    "fa\u212aesvc:DoThing",  # KELVIN SIGN, k in lower case
    "fake\u017fvc:DoThing",  # LONG S, s in upper case
    "fakesvc:[D]oThing",
    " fakesvc:DoThing",
    "fakesvc:DoThing\n",
    "other:DoThing",
    "fakesvc:" + "x" * 129,
    "fakesvc:Do" + "*" * 127,  # DoThing without the limit of 128
    "",
    5,
]


@pytest.mark.parametrize("action", GOOD_ACTIONS + BAD_ACTIONS)
def test_an_action_is_in_the_reference(action: object) -> None:
    assert (action_problem(REFERENCE, action) is None) is (action in GOOD_ACTIONS)


def test_forty_stars_take_no_time() -> None:
    start = time.monotonic()
    assert action_problem(REFERENCE, "fakesvc:" + "*a" * 40 + "b") is not None
    assert time.monotonic() - start < 1


GOOD_KEYS = ["aws:SecureTransport", "AWS:securetransport", "aws:RequestTag/env", "fakesvc:Mode"]
GOOD_KEYS += ["fakesvc:Tag/a", "fakesvc:Obj/k-1", "fakesvc:Tag/" + "x" * 124]
BAD_KEYS = ["aws:RequestTag/", "aws:Nope", "fakesvc:Nope", "fakesvc:Tag", "Mode", "other:Mode"]
BAD_KEYS += ["fa\u212aesvc:Mode", "fakesvc:Mode\n", "global-condition-keys:aws:SecureTransport"]
BAD_KEYS += ["fakesvc:Tag/" + "x" * 125]  # a template value beyond the limit of 128


@pytest.mark.parametrize("key", GOOD_KEYS + BAD_KEYS)
def test_a_condition_key_is_in_the_reference(key: str) -> None:
    assert (key_problem(REFERENCE, key) is None) is (key in GOOD_KEYS)


def test_a_key_outside_the_reference_passes_only_from_the_reviewed_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    oidc = "token.actions.githubusercontent.com:sub"
    assert key_problem(REFERENCE, oidc) is not None
    monkeypatch.setattr(iam, "EXTRA_CONDITION_KEYS", frozenset({oidc}))
    assert key_problem(REFERENCE, oidc.upper()) is None


def test_the_lists_are_reviewed_names() -> None:
    assert all(re.fullmatch("[a-z0-9-]+", prefix) for prefix in iam.SERVICES)
    assert tuple(sorted(set(iam.SERVICES))) == iam.SERVICES and GLOBAL not in iam.SERVICES
    assert all(key == key.lower() for key in iam.EXTRA_CONDITION_KEYS)
    assert all(kind.startswith("aws_") for kind in iam.POLICY_ATTRIBUTES)


def doc(*statements: dict[str, Any], **top: Any) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)} | top)


DENY = {"Effect": "Deny", "Action": "fakesvc:*", "Resource": "*"}


@pytest.mark.parametrize(
    ("text", "problems"),
    [
        (doc(DENY), 0),
        (json.dumps({"Statement": DENY}), 0),  # one statement as an object
        (doc(DENY | {"Condition": {"Bool": {"aws:SecureTransport": "false"}}}), 0),
        (doc(DENY | {"Action": ["fakesvc:DoThing", "fakesvc:Nope"]}), 1),
        (doc({k: v for k, v in DENY.items() if k != "Action"} | {"NotAction": "fakesvc:Nope"}), 1),
        (doc({k: v for k, v in DENY.items() if k != "Action"} | {"NotAction": "fakesvc:Do*"}), 0),
        (doc({"Effect": "Allow", "NotAction": "fakesvc:Do*", "Resource": "*"}), 1),
        (doc(DENY | {"Condition": {"Bool": {"aws:Nope": "false", "fakesvc:x": "y"}}}), 2),
        (doc(DENY, DENY | {"Action": "fakesvc:Nope"}), 1),  # every statement (S-B1)
        (doc(DENY | {"Condition": {"Bool": {}, "StringLike": {"aws:Nope": "x"}}}), 1),
        (doc(), None),  # the document of a mock (WA2)
        (doc(DENY | {"Actions": "fakesvc:*"}), None),
        (doc({k.lower(): v for k, v in DENY.items()}), None),
        (doc(DENY | {"Action": []}), None),
        (doc(DENY | {"Action": 5}), None),
        (doc(DENY | {"NotAction": "fakesvc:*"}), None),
        (doc(DENY | {"Effect": "deny"}), None),
        (doc(DENY | {"Condition": {"Bool": "x"}}), None),
        (doc(DENY, Other="x"), None),
        (doc(DENY).replace('"Action"', '"Action": "fakesvc:*", "Action"'), None),
        ("{", None),
        (None, None),
    ],
)
def test_a_document_has_the_shape_of_iam(text: object, problems: int | None) -> None:
    found = document_problems(REFERENCE, text)
    assert (None if found is None else len(found)) == problems


def document(*statements: dict[str, Any], **block: Any) -> dict[str, Any]:
    """A data "aws_iam_policy_document" block as conftest parse gives it (Conftest 0.71.1)."""
    return {"data": {iam.DOCUMENT: {"d": [{"statement": list(statements)} | block]}}}


STATIC = {"effect": "Deny", "actions": ["fakesvc:*"], "resources": ["arn:${var.x}"]}
CONDITION = {"test": "Bool", "variable": "aws:SecureTransport", "values": ["${var.v}"]}
PRINCIPALS = {"principals": [{"content": [{"type": "*", "identifiers": ["*"]}]}]}


@pytest.mark.parametrize(
    ("body", "codes"),
    [
        (document(STATIC | {"condition": [CONDITION], "dynamic": PRINCIPALS}), []),
        (document(STATIC, dynamic={"statement": [{"content": [STATIC]}]}), ["004"]),
        (document(STATIC | {"dynamic": {"condition": [{"content": [CONDITION]}]}}), ["004"]),
        (document(STATIC | {"actions": '${concat(["fakesvc:DoThing"], [])}'}), ["004"]),
        (document(STATIC | {"actions": ["fakesvc:DoThing", "${var.y}"]}), ["004"]),
        (document(STATIC | {"actions": ["fakesvc:$${x}"]}), ["004"]),
        (document(STATIC | {"effect": '${var.on ? "Allow" : "Deny"}'}), ["004"]),
        (document(STATIC | {"effect": "deny", "not_actions": ["fakesvc:Do*"]}), ["001", "004"]),
        (document(STATIC | {"condition": [CONDITION | {"variable": "${var.k}"}]}), ["004"]),
        (document(STATIC | {"actions": ["fakesvc:Nope"]}), ["001"]),  # in no planned branch
        (document(STATIC | {"actions": ["fakesvc:DoThing\n"]}), ["001"]),  # a heredoc
        (document({"not_actions": ["fakesvc:Do*"]}), ["001"]),  # Allow by default
        (document(STATIC | {"condition": [CONDITION | {"variable": "aws:Nope"}]}), ["001"]),
        (document(STATIC, STATIC | {"actions": ["fakesvc:N"]}), ["001"]),  # every one (S-B1)
        (document(STATIC | {"condition": [CONDITION, CONDITION | {"variable": "a:b"}]}), ["001"]),
        (document(STATIC | {"actions": ["fakesvc:DoThing", "fakesvc:N"]}), ["001"]),
        (document({"effect": "Deny", "not_actions": ["fakesvc:N"]}), ["001"]),
        (document({"effect": "Deny", "not_actions": ["${var.a}"]}), ["004"]),
        (document(STATIC, count=2), []),
        ({"data": {iam.DOCUMENT: {"d": [{"statement": {"actions": []}}]}}}, ["004"]),
        ({"data": {iam.DOCUMENT: {"d": [{}, {}]}}}, ["004"]),
    ],
)
def test_the_literals_of_a_policy_document_in_the_code(
    body: dict[str, Any], codes: list[str]
) -> None:
    count, findings = iam.code_findings("aws/m", REFERENCE, {"main.tf": body, "x.tf": {}})
    assert count == 1 and sorted({f.code[-3:] for f in findings}) == codes
    assert all(f.path == "main.tf" for f in findings)
    assert all(f.message.startswith("data.aws_iam_policy_document.d: ") for f in findings)


def test_every_block_of_every_file_is_checked() -> None:
    good, bad = [{"statement": [STATIC]}], [{"statement": [STATIC | {"actions": ["fakesvc:N"]}]}]
    files = {"a.tf": {"data": {iam.DOCUMENT: {"d": good}}}}
    files["b.tf"] = {"data": {iam.DOCUMENT: {"d": good, "e": bad}}}
    count, findings = iam.code_findings("aws/m", REFERENCE, files)
    assert count == 3 and [(f.path, f.message[:32]) for f in findings] == [
        ("b.tf", "data.aws_iam_policy_document.e: ")
    ]


def test_a_type_without_its_entry_is_a_finding() -> None:
    body: dict[str, Any] = {
        "resource": {"aws_s3_bucket": {"b": [{}]}, "aws_new": {"n": [{}]}, "scaleway_x": {}}
    }
    [finding] = iam.unclassified("aws/m", {"a.tf": {"resource": {}}, "main.tf": body})
    assert (finding.code, finding.path) == ("MODULE-IAM-003", "main.tf")
    assert "aws_new" in finding.message


AWS = {"aws": [{"access_key": "offline"}]}
TESTS: dict[str, dict[str, Any]] = {
    "tests/real.tftest.hcl": {"provider": AWS, "run": {"a": [{}]}},
    "tests/mock.tftest.hcl": {"mock_provider": {"aws": [{}]}, "run": {"a": [{}]}},
    "tests/alias.tftest.hcl": {
        "provider": AWS,
        "mock_provider": {"aws": [{"alias": "m"}]},
        "run": {"a": [{"providers": {"aws": "${aws.m}"}}]},
    },
    "tests/override.tftest.hcl": {"provider": AWS, "run": {"a": [{"override_data": [{}]}]}},
    "tests/none.tftest.hcl": {"run": {"a": [{}]}},
}


def test_only_files_with_the_aws_provider_and_no_mock_or_override_are_real() -> None:
    assert iam.real_files(TESTS) == {"tests/real.tftest.hcl"}


POLICY = {"resource": {"aws_s3_bucket_policy": {"p": [{"policy": "${data.x.json}"}]}}}
BUCKET = {"resource": {"aws_s3_bucket": {"b": [{"bucket": "x"}]}}}
CODE = {"main.tf": POLICY | {"data": {iam.DOCUMENT: {"x": [{}]}}}, "bucket.tf": BUCKET}
GOOD = doc(DENY)
P = "aws_s3_bucket_policy"


def change(name: str, after: dict[str, Any], unknown: Any = None, kind: str = P) -> Any:
    values = {"after": after, "after_unknown": unknown or {}}
    return {"address": f"{kind}.{name}", "mode": "managed", "type": kind, "change": values} | {
        "name": name.partition("[")[0]
    }


def line(path: str, *changes: dict[str, Any]) -> str:
    plan: Any = {"resource_changes": list(changes)} if changes else {"planned_values": {}}
    return json.dumps({"type": "test_plan", "@testfile": path, "test_plan": plan})


def planned(*lines: str, code: Any = None) -> tuple[int, list[str]]:
    code = CODE if code is None else code
    count, found = iam.iam_findings("aws/m", REFERENCE, code, TESTS, "\n".join(lines))
    return count, [f"{f.code[-3:]} {f.path}: {f.message}" for f in found]


REAL, MOCK = "tests\\real.tftest.hcl", "tests/mock.tftest.hcl"
UNKNOWN = {"policy": True}
BUCKET_UNKNOWN = change("b", {"bucket": "x"}, UNKNOWN, "aws_s3_bucket")  # not set: row 4


def test_a_known_document_is_checked_once_for_its_address() -> None:
    good = change("p", {"policy": GOOD})
    assert planned(line(REAL, good, BUCKET_UNKNOWN), line(REAL, good), line(REAL)) == (1, [])
    assert planned(line(MOCK, good))[0] == 0  # a mock or an override counts nothing (W1)
    bad = change("p", {"policy": doc(DENY | {"Action": "fakesvc:Nope"})})
    assert planned(line(REAL, bad, BUCKET_UNKNOWN)) == (
        1,
        [
            "001 tests/real.tftest.hcl: aws_s3_bucket_policy.p policy: action fakesvc:Nope is "
            "not in the service reference"
        ],
    )


@pytest.mark.parametrize(
    ("lines", "found"),
    [
        ([line(REAL, change("p", {}, UNKNOWN))], "p policy is not known at plan time"),
        ([line(REAL, change("p", {"policy": GOOD})), line(REAL, change("p", {}, UNKNOWN))], "p "),
        ([line(REAL, change("p", {"policy": None}))], "planned null in every run"),
        ([line(REAL, change("p", {}))], "p policy is in neither after nor after_unknown"),
        ([line(REAL, change("p", {"policy": "{}"}))], "p policy is not a policy document"),
        ([line(MOCK, change("p", {"policy": GOOD}))], "planned never"),  # W1, W16
        ([line(REAL)], "planned never"),  # refresh-only: nothing planned
        ([line(REAL, change("q", {"policy": GOOD}))], "q is planned, but its block in the code"),
        ([line(REAL).replace('{"planned_values": {}}', "[]")], "a test_plan line"),
        ([line(REAL, change("p[0]", {"policy": GOOD}), change("p[1]", {}, UNKNOWN))], "p[1] "),
    ],
)
def test_a_document_that_cannot_be_checked_is_a_finding(lines: list[str], found: str) -> None:
    findings = planned(*lines)[1]
    assert any(found in f and f.startswith("002 ") for f in findings), findings


def test_null_in_one_run_and_a_document_in_another_passes() -> None:
    code = CODE | {"main.tf": {"resource": {P: {"p": [{"policy": None}]}}}}  # policy = null
    null, good = change("p", {"policy": None}), change("p", {"policy": GOOD})
    assert planned(line(REAL, null), line(REAL, good), code=code) == (1, [])
    assert planned(line(REAL, good), line(REAL, null), code=code) == (1, [])
    assert planned(line(REAL, null), code=code)[1] == [
        "002 : aws_s3_bucket_policy.p policy is set in the code, but planned null in every run "
        "by a test file with the aws provider"
    ]


def test_a_policy_document_block_without_a_checked_document_is_a_finding() -> None:
    code: Any = {"main.tf": {"data": {iam.DOCUMENT: {"x": [{}]}}}}
    assert planned(line(REAL), code=code)[1] == [
        "002 : 1 aws_iam_policy_document blocks, and no planned document was checked"
    ]
    assert planned(line(REAL), code={"main.tf": {}}) == (0, [])


def test_a_block_in_two_files_is_not_readable() -> None:
    # S-B2: the second (type, name) never hides the policy of the first (fail-closed).
    twice = {"a.tf": POLICY, "b.tf": {"resource": {P: {"p": [{}]}}}}
    bad = change("p", {"policy": doc(DENY | {"Action": "fakesvc:Nope"})})
    for code in (twice, dict(reversed(twice.items()))):
        [finding] = planned(line(REAL, bad), code=code)[1]
        assert finding.endswith(
            "aws_s3_bucket_policy.p is planned, but its block in the code is not readable"
        )
