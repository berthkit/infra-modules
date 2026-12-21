import importlib
import os
import sys
from pathlib import Path

import pytest

from conftest import write
from modcheck.workspace import MAX_BYTES, UsageError, copy_module, select

GOOD = {
    "main.tf": "", "versions.tf": "", "types.yaml": "", "README.md": "",
    "tests/plan.tftest.hcl": "", "policy/rules.rego": "", "policy/rules_test.rego": "",
}  # fmt: skip
BAD = [
    "override.tf", "x_override.tf", "extra.tofu", "more.tf.json", "Other.tf", "plan.tftest.hcl",
    "plan.tofutest.hcl", "tests/a.tofutest.hcl", "tests/a.tftest.json", "dev.auto.tfvars",
    "terraform.tfvars", "conftest.toml", "checkov.yaml", ".tflint.hcl", ".checkov.yaml",
    ".terraformrc", ".tflint.d/plugins/x", "tests/sub/a.tftest.hcl", "policy/data.json",
    "modules/x/main.tf", "types.yml",
]  # fmt: skip


def module(tmp_path: Path, extra: dict[str, str] | None = None) -> Path:
    return write(
        tmp_path / "repo", {f"aws/m1/{rel}": t for rel, t in {**GOOD, **(extra or {})}.items()}
    )


def test_the_allowed_files_are_copied(tmp_path: Path) -> None:
    copied, findings = copy_module(module(tmp_path), "aws/m1", tmp_path / "copy")
    assert findings == [] and sorted(copied) == sorted(GOOD)
    files = [p for p in (tmp_path / "copy").rglob("*") if p.is_file()]
    assert sorted(p.relative_to(tmp_path / "copy").as_posix() for p in files) == sorted(GOOD)


@pytest.mark.parametrize("rel", BAD)
def test_any_other_file_fails_and_is_not_copied(tmp_path: Path, rel: str) -> None:
    copied, findings = copy_module(module(tmp_path, {rel: "x"}), "aws/m1", tmp_path / "copy")
    assert [f.code for f in findings] == ["MODULE-FILES-001"]
    assert rel.startswith(findings[0].path) and "Keep only the files" in findings[0].line()
    assert not any(rel.endswith(name) for name in copied if name not in GOOD)


@pytest.mark.parametrize("rel", ["main.tf", "tests/plan.tftest.hcl"])
def test_a_file_over_the_size_limit_fails_and_is_not_copied(tmp_path: Path, rel: str) -> None:
    repo = module(tmp_path, {rel: "#" * MAX_BYTES})
    assert copy_module(repo, "aws/m1", tmp_path / "at")[1] == []  # at the limit
    (repo / "aws/m1" / rel).write_bytes(b"#" * (MAX_BYTES + 1))
    copied, findings = copy_module(repo, "aws/m1", tmp_path / "copy")
    assert [f.line() for f in findings] == [
        f"MODULE-FILES-003 aws/m1/{rel}: is larger than 65536 bytes. Split the file; a file of"
        " a module is 64 KiB at most (docs/conventions.md, Files)."
    ]
    assert rel not in copied


def test_a_file_changed_while_it_is_read_is_not_copied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = module(tmp_path)
    other = (repo / "aws/m1/main.tf").stat()  # what the open file is, after the swap
    monkeypatch.setattr(os, "fstat", lambda fd: other)
    copied, findings = copy_module(repo, "aws/m1", tmp_path / "copy")
    assert "versions.tf" not in copied and "main.tf" in copied
    message = "is not a regular file or changed while it was read"
    assert ("versions.tf", message) in [(f.path, f.message) for f in findings]


def test_five_test_files_of_other_kinds_fail_together(tmp_path: Path) -> None:
    kinds = ["a.tftest.hcl", "a.tofutest.hcl", "tests/a.tofutest.hcl", "tests/a.tftest.json"]
    _, findings = copy_module(module(tmp_path, dict.fromkeys(kinds, "")), "aws/m1", tmp_path / "c")
    assert sorted(f.path for f in findings) == sorted(kinds)


def _link(target: Path, link: Path, directory: bool) -> None:
    try:
        link.symlink_to(target, target_is_directory=directory)
    except OSError:
        pytest.skip("this account cannot create symbolic links")


@pytest.mark.parametrize("rel", ["main.tf", "tests/plan.tftest.hcl", "tests/sub", "policy"])
def test_a_link_fails_and_is_not_followed(tmp_path: Path, rel: str) -> None:
    repo = module(tmp_path)
    outside = write(tmp_path / "outside", {"main.tf": "x", "plan.tftest.hcl": "x"})
    path = repo / "aws/m1" / rel
    if path.exists():
        path.rename(tmp_path / "moved")
    _link(outside if "." not in rel else outside / Path(rel).name, path, "." not in rel)
    copied, findings = copy_module(repo, "aws/m1", tmp_path / "copy")
    assert [(f.code, f.path) for f in findings] == [("MODULE-FILES-001", rel)]
    assert rel not in copied and not (tmp_path / "copy" / rel).exists()


@pytest.mark.skipif(sys.platform != "win32", reason="junctions are a Windows feature")
def test_a_junction_fails(tmp_path: Path) -> None:
    winapi = importlib.import_module("_winapi")  # Windows only: no stubs elsewhere
    repo = module(tmp_path)
    winapi.CreateJunction(
        str(write(tmp_path / "out", {"a.tftest.hcl": ""})), str(repo / "aws/m1/tests/j")
    )
    _, findings = copy_module(repo, "aws/m1", tmp_path / "copy")
    assert [(f.code, f.path) for f in findings] == [("MODULE-FILES-001", "tests/j")]


def test_the_default_selection_is_aws_and_scaleway(tmp_path: Path) -> None:
    repo = write(tmp_path, {"aws/bb/main.tf": "", "aws/aa/main.tf": "", "scaleway/cc/main.tf": ""})
    write(
        repo, {"aws/README.md": "", "scaleway/README.md": "", "tests/fixtures/aws/ff/main.tf": ""}
    )
    assert select(repo, []) == (["aws/aa", "aws/bb", "scaleway/cc"], [])
    assert select(repo, ["aws/bb"]) == (["aws/bb"], [])


def test_code_outside_modules_and_bad_keys_fail(tmp_path: Path) -> None:
    repo = write(tmp_path, {"aws/ok/main.tf": "", "aws/Bad_Name/main.tf": "", "docs/x.tf": ""})
    write(repo, {"aws/y.tofu": "", "main.tftest.hcl": "", ".hidden/z.tf": ""})
    modules, findings = select(repo, [])
    assert modules == ["aws/ok"]
    assert [(f.code, f.path) for f in sorted(findings)] == [
        ("MODULE-FILES-002", "aws/Bad_Name"), ("MODULE-FILES-002", "aws/y.tofu"),
        ("MODULE-FILES-002", "docs/x.tf"), ("MODULE-FILES-002", "main.tftest.hcl"),
    ]  # fmt: skip
    assert "Move OpenTofu code" in findings[0].line()


@pytest.mark.parametrize("keys", [["../x"], ["aws/../../x"], ["gcp/x"], ["aws/X"], ["aws/none"]])
def test_a_wrong_argument_or_an_empty_selection_is_an_error(
    tmp_path: Path, keys: list[str]
) -> None:
    repo = write(tmp_path, {"aws/ok/main.tf": ""})
    with pytest.raises(UsageError):
        select(repo, keys)
    with pytest.raises(UsageError, match="no module"):
        select(write(tmp_path / "empty", {"tests/fixtures/aws/ff/main.tf": ""}), [])


@pytest.mark.parametrize("rel", ["aws", "aws/m2", "tests/fixtures"])
def test_linked_platform_module_or_fixture_directories_fail(tmp_path: Path, rel: str) -> None:
    repo = write(
        tmp_path / "repo", {"aws/m1/main.tf": "", "scaleway/ss/main.tf": "", "tests/x": ""}
    )
    if (repo / rel).exists():
        (repo / rel).rename(tmp_path / "moved")
    _link(write(tmp_path / "outside", {"m3/main.tf": ""}), repo / rel, True)
    modules, findings = select(repo, [])
    assert [(f.code, f.path) for f in findings] == [("MODULE-FILES-001", rel)]
    assert "aws/m2" not in modules and "scaleway/ss" in modules
    if rel == "aws/m2":
        _, inner = copy_module(repo, rel, tmp_path / "copy")
        assert [(f.code, f.path) for f in inner] == [("MODULE-FILES-001", "")]


ATTRIBUTES = "* text=auto eol=lf\n"


@pytest.mark.parametrize(
    ("files", "paths"),
    [
        ({"aws/.gitattributes": "m1/outputs.tf export-subst\n"}, ["aws/.gitattributes"]),
        ({"scaleway/ss/.gitattributes": "*.tf -text\n"}, ["scaleway/ss/.gitattributes"]),
        ({"aws/m1/tests/.gitattributes": ""}, ["aws/m1/tests/.gitattributes"]),
        (
            {".gitattributes": "* text=auto eol=lf\nmonitoring.tf export-ignore\n"},
            [".gitattributes"],
        ),
        ({".gitattributes": "* text=auto eol=crlf\n"}, [".gitattributes"]),
    ],
)
def test_attributes_that_can_change_a_package_fail(
    tmp_path: Path, files: dict[str, str], paths: list[str]
) -> None:
    # git archive applies them: a package would differ from the reviewed tree.
    repo = write(tmp_path, {"aws/m1/main.tf": "", "scaleway/ss/main.tf": "", **files})
    _, findings = select(repo, [])
    found = [(f.code, f.path) for f in findings if f.code == "MODULE-FILES-004"]
    assert found == [("MODULE-FILES-004", path) for path in paths]
    assert "Remove the file" in findings[0].line()


@pytest.mark.parametrize("text", [ATTRIBUTES, ATTRIBUTES.strip()])
def test_the_root_attributes_of_this_repository_pass(tmp_path: Path, text: str) -> None:
    repo = write(
        tmp_path, {"aws/m1/main.tf": "", ".gitattributes": text, "docs/.gitattributes": ""}
    )
    assert select(repo, []) == (["aws/m1"], [])  # outside aws/ and scaleway/: package_check


def test_the_repository_has_one_gitattributes_with_the_allowed_text() -> None:
    root = Path(__file__).resolve().parents[1]
    skip = {".git", ".venv", ".mypy_cache", ".ruff_cache", ".pytest_cache", "__pycache__"}
    found = sorted(
        p.relative_to(root).as_posix()
        for p in root.rglob(".gitattributes")
        if not skip & set(p.relative_to(root).parts)
    )
    assert found == [".gitattributes"]
    assert (root / ".gitattributes").read_bytes() == ATTRIBUTES.encode()
