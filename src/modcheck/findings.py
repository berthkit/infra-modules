"""Findings, their codes and the report: one sorted line each, no time stamps."""

import re
from dataclasses import dataclass

# What to do, for each code; the message says what is wrong.
ADVICE = {
    "MODULE-FILES-001": "Keep only the files of the module layout (docs/conventions.md, Files).",
    "MODULE-FILES-002": "Move OpenTofu code into a module directory <platform>/<name>.",
    "MODULE-FILES-003": "Split the file; a file of a module is 64 KiB at most (docs/conventions.md,"
    " Files).",
    "MODULE-FILES-004": "Remove the file; at the root only * text=auto eol=lf is allowed "
    "(docs/conventions.md, Files).",
    "MODULE-BLOCK-001": "Use only the blocks of the allow list (docs/conventions.md, Blocks).",
    "MODULE-TEST-001": "Add tests/<name>.tftest.hcl with at least one run block.",
    "MODULE-TEST-002": "Use only the blocks of the allow list; every run says command = plan.",
    "MODULE-TEST-003": "Mock the provider with mock_provider, or (hashicorp/aws only) use a "
    'provider block with the keys "offline" and the four skip_ flags set to true.',
    "MODULE-TEST-004": "Make every run block pass with command = plan.",
    "MODULE-TOOL-001": "Fix what the tool reports; run modcheck check again.",
    "MODULE-CHECKOV-001": "Fix the resource, or skip the check in its block with a reason.",
    "MODULE-CHECKOV-002": "Make every file parse; Checkov skips a file it cannot parse.",
    "MODULE-CHECKOV-003": "Give the reason: # checkov:skip=<ID>:<reason>.",
    "MODULE-TYPES-001": "Add the type to types.yaml, or remove it from the code.",
    "MODULE-TYPES-002": "Remove the type from types.yaml, or use it in the code.",
    "MODULE-TYPES-003": "Use another type; no module may use this one.",
    "MODULE-TYPES-004": "Keep ephemeral empty; no module may use ephemeral types yet.",
    "MODULE-TYPES-005": "Write types.yaml as in docs/conventions.md, Resource types.",
    "MODULE-FUNC-001": "Build the value from inputs; do not write these names before (, nor "
    "path.cwd, even in comments (docs/conventions.md, Functions).",
    "MODULE-FUNC-002": "Fix what tflint reports instead of turning it off.",
    "MODULE-STATE-001": "Give every resource of a type with data one lifecycle block with "
    "prevent_destroy = true, the literal (docs/conventions.md, Data protection).",
    "MODULE-STATE-002": "Do not remove a resource with data in a module; the plan check of the "
    "tool decides (docs/conventions.md, Data protection).",
    "MODULE-IAM-001": "Use an action or condition key of the AWS service reference with a service "
    "prefix of SERVICES, and no Allow with NotAction; a key outside it needs a reviewed entry in "
    "EXTRA_CONDITION_KEYS (docs/conventions.md, IAM and resource policies).",
    "MODULE-IAM-002": "Plan the policy with the aws provider and fake keys, without mocks or "
    "overrides, in one test file, set the policy attribute in code and build it from values "
    "known at plan time (docs/conventions.md, Tests).",
    "MODULE-IAM-003": "Add the type to POLICY_ATTRIBUTES in src/modcheck/iam.py with its policy "
    "attributes, in the review of the module.",
    "MODULE-IAM-004": "Write actions, not_actions, effect and condition variables of "
    "aws_iam_policy_document as literals, without dynamic blocks; put an optional statement in "
    "its own document joined by source_policy_documents (docs/conventions.md, IAM and resource "
    "policies).",
}

# Anything but printable ASCII: controls, line separators, marks of text direction, and
# characters the code page of a pipe (cp1250 on Windows) cannot write.
_UNSAFE = re.compile("[^\\x20-\\x7e]")


def _code(match: re.Match[str]) -> str:
    point = ord(match.group())
    return f"\\u{point:04x}" if point <= 0xFFFF else f"\\U{point:08x}"


def escape(text: str) -> str:
    """Text from a module (names, tool output) as printable ASCII: \\uXXXX for anything else."""
    return _UNSAFE.sub(_code, text)


@dataclass(frozen=True, order=True)
class Finding:
    module: str
    code: str
    path: str
    message: str

    def line(self) -> str:
        where = "/".join(part for part in (self.module, self.path) if part)
        return escape(f"{self.code} {where}: {self.message}. {ADVICE[self.code]}")


class ToolError(Exception):
    """A step could not run or its result is not understood: exit code 1, never 0."""
