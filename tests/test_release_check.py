"""release_check: the two decisions of release.yml about the registry (CONTRIBUTING.md).

The texts of ORAS are those of ORAS 1.5.0 on a missing tag, a missing package and a
missing host, read 2026-12-21.
"""

import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

import pytest

from conftest import write

SCRIPT = Path(__file__).resolve().parents[1] / ".github" / "scripts" / "release_check.py"
REF = "ghcr.io/berthkit/infra-modules:aws_m1_v0.1.0"
DIGEST, OTHER = "sha256:" + "a" * 64, "sha256:" + "b" * 64
REGISTRY = "Error response from registry: "
NEW = f"{REGISTRY}failed to resolve digest: {REF}: not found\n"
TYPE = "application/vnd.opentofu.modulepkg"
ZIP = b"PK\x03\x04 the checked zip"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("release_check", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["release_check"] = module
    spec.loader.exec_module(module)
    return module


release_check = _load()


@pytest.mark.parametrize(
    ("code", "out", "err", "said"),
    [
        ("0", f"{DIGEST}\n", "", "exists with the same digest"),  # the run is run again
        ("1", "", NEW, "is new"),
        ("0", f"{OTHER}\n", "", None),
        ("0", "", "", None),
        ("1", "", f"{REGISTRY}denied: requested access to the resource is denied\n", None),
        ("1", "", 'Error: exec: "oras": executable file not found in $PATH\n', None),
        ("1", "", "Error: failed to resolve digest: Head ...: no such host\n", None),
        ("1", "", NEW.replace(REF, REF + "x"), None),  # not found, but another reference
        ("1", "", f"{NEW}{NEW}", None),
        ("0", f"{DIGEST}\n{OTHER}\n", "", None),  # the digest and a second line
        ("0", f"{OTHER}\n", NEW, None),  # exit code 0: a not found on stderr says nothing
    ],
)
def test_an_existing_oci_tag(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    code: str,
    out: str,
    err: str,
    said: str | None,
) -> None:
    write(tmp_path, {"out": out, "err": err})
    args = ["existing", REF, DIGEST, code, str(tmp_path / "out"), str(tmp_path / "err")]
    assert release_check.main(args) == (1 if said is None else 0)
    printed = capsys.readouterr().out
    if said is None:
        assert printed.startswith("::error title=release::") and printed.count("\n") == 1
    else:
        assert printed == f"{REF} {said}\n"


def manifest(layers: list[object] | None = None, **change: object) -> bytes:
    layer = {"mediaType": "archive/zip", "digest": "sha256:" + hashlib.sha256(ZIP).hexdigest()}
    body = {"schemaVersion": 2, "artifactType": TYPE, "layers": [layer | {"size": len(ZIP)}]}
    return json.dumps(body | ({} if layers is None else {"layers": layers}) | change).encode()


GOOD = json.loads(manifest())["layers"][0]


@pytest.mark.parametrize(
    ("raw", "problem"),
    [
        (manifest(), None),
        (manifest(artifactType="application/vnd.oci.image.config.v1+json"), "artifactType"),
        (manifest([]), "not exactly one layer"),
        (manifest([GOOD, GOOD]), "not exactly one layer"),
        (manifest([GOOD | {"digest": DIGEST}]), "the layer is not the zip that was checked"),
        (manifest([GOOD | {"size": len(ZIP) + 1}]), "the layer is not the zip that was checked"),
        (manifest([GOOD | {"mediaType": "application/zip"}]), "the layer is not the zip"),
        (manifest(["x"]), "not exactly one layer"),
        (b"[]", "the manifest is not a JSON object"),
        (b"\xff not json", "the manifest is not a JSON object"),
    ],
)
def test_the_manifest_in_the_registry(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], raw: bytes, problem: str | None
) -> None:
    (tmp_path / "manifest.json").write_bytes(raw)
    (tmp_path / "module.zip").write_bytes(ZIP)
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    args = ["manifest", str(tmp_path / "manifest.json"), str(tmp_path / "module.zip"), digest]
    assert release_check.main([*args, TYPE]) == (0 if problem is None else 1)
    printed = capsys.readouterr().out
    assert printed == "" if problem is None else f"::error title=release::{problem}" in printed


def test_a_manifest_without_the_digest_of_the_layout_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "manifest.json").write_bytes(manifest())
    (tmp_path / "module.zip").write_bytes(ZIP)
    args = [str(tmp_path / "manifest.json"), str(tmp_path / "module.zip"), DIGEST, TYPE]
    assert release_check.main(["manifest", *args]) == 1
    assert "the manifest does not have the digest of the layout" in capsys.readouterr().out


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["existing", REF, DIGEST, "0", "out"],
        ["existing", REF, "sha256:a", "0", "o", "e"],
        ["existing", REF, "", "0", "OUT", "ERR"],  # the files exist; the digest is empty
    ],
)
def test_wrong_arguments_or_a_missing_file_fail(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], args: list[str]
) -> None:
    write(tmp_path, {"OUT": "", "ERR": ""})
    paths = {"OUT": str(tmp_path / "OUT"), "ERR": str(tmp_path / "ERR")}
    assert release_check.main([paths.get(arg, arg) for arg in args]) == 1
    assert release_check.main(["manifest", str(tmp_path / "none"), "z", DIGEST, TYPE]) == 1
    assert capsys.readouterr().out.count("::error title=release::") == 2
