"""Which modules to check, and the copy of each: only allowed files, never through a link.

Every later check and every tool reads the copy, so the module cannot change between the
checks and the tools, and no file outside the allow list reaches any tool.
"""

import os
import re
import stat
from collections.abc import Sequence
from pathlib import Path

from modcheck.findings import Finding

PLATFORMS = ("aws", "scaleway")
MODULE_KEY = re.compile(r"(aws|scaleway)/[a-z0-9][a-z0-9-]{1,62}")
FIXTURES = ("tests", "fixtures")  # the one place for OpenTofu code outside modules
_STEM = r"[a-z0-9][a-z0-9_-]*"
ROOT_FILES = re.compile(rf"{_STEM}\.tf|types\.yaml|README\.md")
OVERRIDE = re.compile(r"(.*_)?override\.tf")
SUBDIRS = {"tests": re.compile(rf"{_STEM}\.tftest\.hcl"), "policy": re.compile(rf"{_STEM}\.rego")}
MAX_BYTES = 65536  # the scan of raw text is quadratic in the worst case (conventions, Files)
CODE = re.compile(r".*\.(tf|tofu|tf\.json|tftest\.hcl|tofutest\.hcl|tftest\.json)")
# git archive applies .gitattributes (export-ignore, export-subst, eol, filters), so the
# package of a release could differ from the reviewed tree; the root may only fix LF.
ATTRIBUTES = ".gitattributes"
ROOT_ATTRIBUTES = (b"* text=auto eol=lf\n", b"* text=auto eol=lf")


class UsageError(Exception):
    """A wrong argument or an empty selection: exit code 1."""


def linked(path: Path) -> bool:
    """A symbolic link, a junction or any other reparse point, never followed."""
    st = os.lstat(path)
    attributes = getattr(st, "st_file_attributes", 0)
    return stat.S_ISLNK(st.st_mode) or bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def select(repo: Path, keys: Sequence[str]) -> tuple[list[str], list[Finding]]:
    """The module keys to check and the findings on the layout of the repository."""
    for key in keys:
        if not MODULE_KEY.fullmatch(key):
            raise UsageError(f"{key!r} is not a module key <aws|scaleway>/<name>")
    root = repo.resolve()
    findings: list[Finding] = []

    def link(rel: str) -> bool:
        if os.path.lexists(root / rel) and linked(root / rel):
            findings.append(Finding("", "MODULE-FILES-001", rel, "is a link"))
            return True
        return False

    platforms = {p for p in PLATFORMS if os.path.lexists(root / p) and not link(p)}
    link("/".join(FIXTURES))
    found: list[str] = []
    for platform in sorted(platforms):
        for entry in sorted(os.scandir(root / platform), key=lambda e: e.name):
            key = f"{platform}/{entry.name}"
            if not entry.is_dir(follow_symlinks=False) and not entry.is_symlink():
                continue  # a file next to the modules; code there is found below
            if link(key):
                continue
            if not MODULE_KEY.fullmatch(key):
                findings.append(Finding("", "MODULE-FILES-002", key, "is not a module key"))
            else:
                found.append(key)
    findings += _stray_code(root)
    findings += _attributes(root)
    if keys:
        missing = sorted(set(keys) - set(found) - {finding.path for finding in findings})
        if missing:
            raise UsageError(f"no such module: {', '.join(missing)}")
        found = [key for key in found if key in keys]
    for key in found:  # inside the repository after resolving, whatever was given
        if not (root / key).resolve().is_relative_to(root):
            raise UsageError(f"{key} resolves outside {root}")
    if not found and not findings:
        raise UsageError(f"no module to check in {root}")
    return found, findings


def _stray_code(root: Path) -> list[Finding]:
    """OpenTofu code outside <platform>/<name>/ and tests/fixtures/."""
    findings = []
    for top, dirs, files in os.walk(root):
        rel = Path(top).relative_to(root).parts
        if rel and rel[0] in PLATFORMS:
            dirs.clear()  # a platform directory: its modules are checked one by one
        keep = (d for d in dirs if not d.startswith(".") and (*rel, d) != FIXTURES)
        dirs[:] = [d for d in keep if not linked(Path(top) / d)]
        for name in files:
            if CODE.fullmatch(name):
                path = "/".join((*rel, name))
                findings.append(Finding("", "MODULE-FILES-002", path, "is outside any module"))
    return findings


def _head(path: Path) -> bytes:
    with path.open("rb") as handle:
        return handle.read(64)


def _attributes(root: Path) -> list[Finding]:
    """A .gitattributes under aws/ or scaleway/, or one at the root with other text."""
    findings = []
    top = root / ATTRIBUTES
    if os.path.lexists(top) and (
        linked(top) or not top.is_file() or _head(top) not in ROOT_ATTRIBUTES
    ):
        findings.append(Finding("", "MODULE-FILES-004", ATTRIBUTES, "has other attributes"))
    for platform in PLATFORMS:
        if not os.path.lexists(root / platform) or linked(root / platform):
            continue  # a linked platform directory is MODULE-FILES-001
        for here, dirs, files in os.walk(root / platform):
            dirs[:] = [d for d in dirs if not linked(Path(here) / d)]
            if ATTRIBUTES in files or ATTRIBUTES in dirs:
                path = (Path(here) / ATTRIBUTES).relative_to(root).as_posix()
                findings.append(Finding("", "MODULE-FILES-004", path, "is not allowed here"))
    return findings


def copy_module(repo: Path, key: str, dest: Path) -> tuple[list[str], list[Finding]]:
    """Copy the allowed files of the module to dest; a finding for anything else.

    The list of copied files is what every later check reads, never a new glob.
    """
    source = repo.resolve() / key
    findings: list[Finding] = []
    copied: list[str] = []

    def bad(rel: str, what: str) -> None:
        findings.append(Finding(key, "MODULE-FILES-001", rel, what))

    if linked(source) or not source.is_dir():
        bad("", "the module directory is a link or not a directory")
        return copied, findings
    dest.mkdir(parents=True)
    for entry in sorted(child.name for child in source.iterdir()):
        path = source / entry
        if linked(path):
            bad(entry, "is a link, junction or reparse point")
        elif entry.startswith("."):
            bad(entry, "hidden files and directories are not allowed")
        elif path.is_dir() and entry in SUBDIRS:
            (dest / entry).mkdir()
            for name in sorted(child.name for child in path.iterdir()):
                rel = f"{entry}/{name}"
                if linked(path / name):
                    bad(rel, "is a link, junction or reparse point")
                elif not SUBDIRS[entry].fullmatch(name):
                    bad(rel, f"is not allowed in {entry}/")
                elif error := _copy(path / name, dest / rel, key, rel):
                    findings.append(error)
                else:
                    copied.append(rel)
        elif path.is_dir():
            bad(entry, "the only directories are tests/ and policy/")
        elif OVERRIDE.fullmatch(entry) or not ROOT_FILES.fullmatch(entry):
            bad(entry, "is not allowed in a module")
        elif error := _copy(path, dest / entry, key, entry):
            findings.append(error)
        else:
            copied.append(entry)
    return copied, findings


def _copy(source: Path, target: Path, key: str, rel: str) -> Finding | None:
    """Copy a regular file that is still the one lstat saw, up to MAX_BYTES; else a finding."""
    changed = Finding(
        key, "MODULE-FILES-001", rel, "is not a regular file or changed while it was read"
    )
    before = os.lstat(source)
    if not stat.S_ISREG(before.st_mode):
        return changed
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(source, flags), "rb") as handle:
        if not os.path.samestat(before, os.fstat(handle.fileno())):
            return changed
        data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        return Finding(key, "MODULE-FILES-003", rel, f"is larger than {MAX_BYTES} bytes")
    target.write_bytes(data)
    return None
