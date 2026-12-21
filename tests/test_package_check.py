"""package_check: the unpacked package is exactly the tree of the commit (release.yml).

Each test builds a repository in tmp_path, makes the zip with git archive as release.yml
does, and unpacks it. Git runs through the helper of package_check.py, the one place
outside isolation.py that starts a process (test_repository.py).
"""

import importlib.util
import sys
import zipfile
from pathlib import Path
from types import ModuleType

import pytest

from conftest import write

SCRIPT = Path(__file__).resolve().parents[1] / ".github" / "scripts" / "package_check.py"
FILES = {
    ".gitattributes": "* text=auto eol=lf\n",
    "aws/m1/main.tf": "locals {}\n",
    "aws/m1/outputs.tf": 'output "x" {\n  value = "$Format:%H$"\n}\n',
    "aws/m1/monitoring.tf": "locals {}\n",
    "README.md": "x\n",
}
COMMIT = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("package_check", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["package_check"] = module
    spec.loader.exec_module(module)
    return module


package_check = _load()


def git(repo: Path, *args: str, stdin: bytes | None = None) -> str:
    raw: bytes = package_check.git(repo, *args, stdin=stdin)
    return raw.decode().strip()


def repository(tmp_path: Path, files: dict[str, str] | None = None) -> Path:
    repo = write(tmp_path / "repo", FILES if files is None else files)
    git(repo, "init", "-q")
    git(repo, "config", "core.autocrlf", "false")
    git(repo, "add", "-A")
    return repo


def commit(repo: Path) -> str:
    git(repo, *COMMIT, "commit", "-q", "-m", "x")
    return git(repo, "rev-parse", "HEAD")


def unpacked(repo: Path, sha: str) -> Path:
    """git archive --format=zip of the commit, unpacked, as in release.yml."""
    archive, tree = repo.parent / "package.zip", repo.parent / "tree"
    git(repo, "archive", "--format=zip", f"--output={archive}", sha)
    with zipfile.ZipFile(archive) as package:
        package.extractall(tree)
    return tree


def check(repo: Path, tree: Path, sha: str, capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    code = package_check.main([str(tree), sha], repo)
    return code, capsys.readouterr().out


def test_the_tree_of_the_commit_passes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = repository(tmp_path)
    sha = commit(repo)
    code, out = check(repo, unpacked(repo, sha), sha, capsys)
    assert (code, out) == (0, "package_check: 5 files, 0 differences\n")


def test_a_blob_with_crlf_is_no_difference(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = repository(tmp_path)
    blob = git(repo, "hash-object", "-w", "--no-filters", "--stdin", stdin=b"a\r\nb\r\n")
    git(repo, "update-index", "--add", "--cacheinfo", f"100644,{blob},aws/m1/crlf.tf")
    sha = commit(repo)
    tree = unpacked(repo, sha)
    assert (tree / "aws/m1/crlf.tf").read_bytes() == b"a\r\nb\r\n"
    assert check(repo, tree, sha, capsys)[0] == 0


@pytest.mark.parametrize(
    ("attributes", "line"),
    [
        ("m1/monitoring.tf export-ignore\n", "DIFF missing aws/m1/monitoring.tf"),
        ("m1/outputs.tf export-subst\n", "DIFF content aws/m1/outputs.tf"),
    ],
)
def test_an_attribute_that_changes_the_archive_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], attributes: str, line: str
) -> None:
    repo = repository(tmp_path, {**FILES, "aws/.gitattributes": attributes})
    sha = commit(repo)
    code, out = check(repo, unpacked(repo, sha), sha, capsys)
    assert code == 2
    assert f"{line}\n" in out and out.endswith(", 1 differences\n")


@pytest.mark.parametrize(("mode", "kind"), [("120000", "link"), ("160000", "submodule")])
def test_a_link_or_a_submodule_in_the_tree_fails_whatever_the_directory_holds(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], mode: str, kind: str
) -> None:
    repo = repository(tmp_path)
    target = git(repo, "hash-object", "-w", "--stdin", stdin=b"README.md")
    if kind == "submodule":
        target = commit(repo)
    git(repo, "update-index", "--add", "--cacheinfo", f"{mode},{target},aws/m1/{kind}.tf")
    sha = commit(repo)
    code, out = check(repo, unpacked(repo, sha), sha, capsys)  # whatever the zip held
    assert code == 2
    assert f"DIFF mode {mode} aws/m1/{kind}.tf\n" in out


def test_a_link_in_the_directory_fails_and_is_not_followed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = repository(tmp_path)
    sha = commit(repo)
    tree = unpacked(repo, sha)
    copy = write(tmp_path / "outside", {"main.tf": "locals {}\n"}) / "main.tf"
    (tree / "aws/m1/main.tf").unlink()
    try:
        (tree / "aws/m1/main.tf").symlink_to(copy)  # the same bytes behind the link
    except OSError:
        pytest.skip("this account cannot create symbolic links")
    code, out = check(repo, tree, sha, capsys)
    assert code == 2
    assert "DIFF not a regular file aws/m1/main.tf\n" in out


def test_a_linked_directory_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = repository(tmp_path)
    sha = commit(repo)
    tree = unpacked(repo, sha)
    outside = tmp_path / "outside-m1"
    (tree / "aws/m1").rename(outside)
    try:
        (tree / "aws/m1").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("this account cannot create symbolic links")
    code, out = check(repo, tree, sha, capsys)
    assert code == 2
    assert "DIFF not a regular file aws/m1\n" in out
    assert "DIFF missing aws/m1/main.tf\n" in out


def test_an_extra_or_changed_file_fails_with_an_escaped_name(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = repository(tmp_path)
    sha = commit(repo)
    tree = write(unpacked(repo, sha), {"aws/m1/x‮.tf": "", "README.md": "y\n"})
    code, out = check(repo, tree, sha, capsys)
    assert code == 2
    assert out == (
        "DIFF content README.md\nDIFF extra aws/m1/x\\u202e.tf\n"
        "package_check: 5 files, 2 differences\n"
    )


@pytest.mark.parametrize("sha", ["HEAD", "0" * 39, "0" * 40, "-h" + "0" * 38])
def test_a_wrong_commit_is_an_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], sha: str
) -> None:
    repo = repository(tmp_path)
    tree = unpacked(repo, commit(repo))
    code, out = check(repo, tree, sha, capsys)
    assert code == 1
    assert out.startswith("ERROR package_check: ")


def test_a_missing_directory_or_wrong_arguments_are_an_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = repository(tmp_path)
    sha = commit(repo)
    assert check(repo, tmp_path / "none", sha, capsys)[0] == 1
    assert package_check.main([sha], repo) == 1
    assert "ERROR package_check: usage" in capsys.readouterr().out


@pytest.mark.parametrize("name", ["a\\b.tf", "a b.tf"])
def test_a_name_outside_the_portable_characters_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    repo = repository(tmp_path)
    git(repo, "config", "core.protectNTFS", "false")  # git on Windows refuses \ otherwise
    blob = git(repo, "hash-object", "-w", "--stdin", stdin=b"locals {}\n")
    git(repo, "update-index", "--add", "--cacheinfo", f"100644,{blob},aws/m1/{name}")
    sha = commit(repo)
    code, out = check(repo, unpacked(repo, sha), sha, capsys)
    assert code == 2
    assert f"DIFF name aws/m1/{name}\n" in out
