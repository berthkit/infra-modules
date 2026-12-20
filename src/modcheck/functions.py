"""Functions that read files or paths of the host, path.cwd and tflint-ignore, on raw text.

The check reads the text of each .tf and test file, comments and strings included: a
call can hide behind core::, a comment or a new line before its parenthesis, or a colon
(cond ? a :file(x)). A false hit in a comment costs a rewording; a miss costs a file.
"""

import re
from pathlib import Path

from modcheck.findings import Finding

FORBIDDEN = (
    "abspath",
    "file",
    "filebase64",
    "filebase64sha256",
    "filebase64sha512",
    "fileexists",
    "filemd5",
    "fileset",
    "filesha1",
    "filesha256",
    "filesha512",
    "pathexpand",
    "templatefile",
    "templatestring",
)
# Spaces, new lines and comments, which HCL allows between the parts of a call; atomic and
# possessive, so a long run of comments cannot make the search backtrack for ever.
_GAP = r"(?:\s|(?>/\*.*?\*/)|(?://|#)[^\n]*+)*+"
# Only "not after a word character": never "not after a colon", which lets :file( pass.
# path.cwd is the absolute path of the host, like abspath; path.module and path.root are not.
_NAMES = rf"core{_GAP}:{_GAP}:|path{_GAP}\.{_GAP}cwd|(?:{'|'.join(FORBIDDEN)}){_GAP}\("
_CALL = re.compile(rf"(?<!\w)(?:{_NAMES})", re.S)
RULES = (
    ("MODULE-FUNC-001", _CALL, "reads files or paths of the host, or is a core:: call"),
    ("MODULE-FUNC-002", re.compile("tflint-ignore"), "turns tflint findings off"),
)


def text_findings(key: str, copy: Path, files: list[str]) -> list[Finding]:
    """A finding for each forbidden call or core:: and each tflint-ignore, with its line."""
    findings = []
    for name in files:
        text = (copy / name).read_bytes().decode("utf-8", errors="replace")
        for code, pattern, what in RULES:
            for match in pattern.finditer(text):
                where = f"{name}:{text.count(chr(10), 0, match.start()) + 1}"
                found = " ".join(match.group().split())[:60]
                findings.append(Finding(key, code, where, f"{found} {what}"))
    return findings
