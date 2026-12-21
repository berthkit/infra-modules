"""package_check: the unpacked package is exactly the tree of the tagged commit.

Usage, in the clone: package_check.py <directory> <commit>. release.yml unpacks the zip
of git archive into <directory>; an attribute such as export-ignore or export-subst, a
filter or a link would make the package differ from the commit that was reviewed. Every
entry of git ls-tree -r must be a file of mode 100644 or 100755 whose bytes in the
directory hash to its blob (git hash-object --no-filters), and the directory must hold
nothing else. Links in the directory are never followed: a link is a difference. A name
outside [A-Za-z0-9._/-] is a difference too: a backslash is a separator on Windows.

Exit codes: 0 equal, 2 differences (one DIFF line each), 1 an error. Names are written
as printable ASCII. Standard library only: it runs on the system python3 of the runner.
"""

import os
import re
import stat
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

MODES = frozenset({"100644", "100755"})
_COMMIT = re.compile(r"[0-9a-f]{40}")
_UNSAFE = re.compile("[^\\x20-\\x7e]")
_PORTABLE = re.compile(r"[A-Za-z0-9._/-]+")
_TIMEOUT = 300.0


class PackageError(Exception):
    """The check cannot decide: exit code 1."""


def _code(match: re.Match[str]) -> str:
    point = ord(match.group())
    return f"\\u{point:04x}" if point <= 0xFFFF else f"\\U{point:08x}"


def escape(text: str) -> str:
    """Printable ASCII: \\uXXXX for anything else, as modcheck writes names."""
    return _UNSAFE.sub(_code, text)


def git(repo: Path, *args: str, stdin: bytes | None = None) -> bytes:
    """The output of one git command in repo; an error when it fails."""
    result = subprocess.run(  # noqa: S603 - an argument list, no shell, a timeout
        ["git", *args],  # noqa: S607 - git of the runner, as actions/checkout uses
        cwd=repo,
        input=stdin,
        capture_output=True,
        timeout=_TIMEOUT,
        check=False,
    )
    if result.returncode != 0:
        raise PackageError(f"git {args[0]} ended with code {result.returncode}")
    return result.stdout


def _name(raw: bytes) -> str:
    return raw.decode("utf-8", "surrogateescape")


def tree(repo: Path, commit: str) -> dict[str, tuple[str, str]]:
    """Path to (mode, object) of every entry of the commit."""
    entries = {}
    for record in git(repo, "ls-tree", "-r", "-z", "--full-tree", commit).split(b"\0"):
        if record:
            meta, _, path = record.partition(b"\t")
            mode, _kind, obj = meta.decode("ascii").split(" ")
            entries[_name(path)] = (mode, obj)
    return entries


def listing(directory: Path) -> tuple[list[str], list[str]]:
    """The regular files under directory, and every other entry; links are not followed."""
    files: list[str] = []
    other: list[str] = []
    for top, dirs, names in os.walk(directory):
        rel = Path(top).relative_to(directory)
        for name in list(dirs):
            if not stat.S_ISDIR(os.lstat(Path(top) / name).st_mode):
                dirs.remove(name)  # a link to a directory: reported, never entered
                names.append(name)
        for name in names:
            mode = os.lstat(Path(top) / name).st_mode
            (files if stat.S_ISREG(mode) else other).append((rel / name).as_posix())
    return sorted(files), sorted(other)


def differences(repo: Path, directory: Path, commit: str) -> tuple[int, list[str]]:
    """The number of files of the commit and one line per difference, sorted by path.

    An entry of another mode fails whatever the directory holds under its path."""
    entries = tree(repo, commit)
    bad = {path: f"mode {mode}" for path, (mode, _) in entries.items() if mode not in MODES}
    expected = {path: obj for path, (mode, obj) in entries.items() if path not in bad}
    files, other = listing(directory)
    found = list(bad.items())
    found += [(path, "name") for path in entries if not _PORTABLE.fullmatch(path)]
    found += [(path, "not a regular file") for path in other if path not in bad]
    found += [(path, "missing") for path in set(expected) - set(files)]
    found += [(path, "extra") for path in files if path not in expected and path not in bad]
    common = [path for path in files if path in expected]
    hashable = [path for path in common if "\n" not in path and "\r" not in path]
    found += [(path, "content") for path in common if path not in hashable]  # cannot hash
    paths = "".join(f"{directory.absolute() / path}\n" for path in hashable)
    raw = git(repo, "hash-object", "--no-filters", "--stdin-paths", stdin=os.fsencode(paths))
    blobs = raw.decode("ascii").split()
    if len(blobs) != len(hashable):
        raise PackageError("git hash-object did not hash every file")
    found += [
        (p, "content") for p, blob in zip(hashable, blobs, strict=True) if blob != expected[p]
    ]
    return len(expected), [f"{kind} {path}" for path, kind in sorted(found)]


def main(argv: Sequence[str] | None = None, repo: Path | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        if len(args) != 2:
            raise PackageError("usage: package_check.py <directory> <commit>")
        directory, commit = Path(args[0]), args[1]
        if not _COMMIT.fullmatch(commit):
            raise PackageError("the commit must be 40 lower-case hex digits")
        if not directory.is_dir() or directory.is_symlink():
            raise PackageError("the directory does not exist")
        count, lines = differences(Path.cwd() if repo is None else repo, directory, commit)
    except (PackageError, OSError, subprocess.SubprocessError, UnicodeError) as exc:
        print(escape(f"ERROR package_check: {exc}"))
        return 1
    for line in lines:
        print(escape(f"DIFF {line}"))
    print(f"package_check: {count} files, {len(lines)} differences")
    return 2 if lines else 0


if __name__ == "__main__":
    sys.exit(main())
