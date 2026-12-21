"""release_check: two decisions of release.yml about the registry, kept here for the tests.

existing <reference> <digest> <code> <stdout> <stderr>: what oras resolve said about the
    OCI tag before the push. Exit 0 when the tag has the digest of the package (a run run
    again) or is new; 1 when it has another digest or the answer is anything else. Only the
    not found of ORAS 1.5.0 for this very reference is new: a denied, a missing host or a
    missing program says nothing about the tag.
manifest <manifest> <zip> <digest> <artifact type>: the manifest fetched by digest is the
    package: its bytes have the digest, and it has the artifact type and exactly one
    archive/zip layer that is the checked zip.

Each problem is one ::error line. Standard library only: it runs on the system python3
of the runner.
"""

import hashlib
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
# ORAS 1.5.0 on a missing tag of an existing package (ghcr.io, read 2026-12-21).
_NEW = "Error response from registry: failed to resolve digest: {}: not found"


def _sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def existing(reference: str, digest: str, code: str, out: str, err: str) -> list[str]:
    """No problem when the push may go on; it says which case it is."""
    if code != "0":
        if err.strip() == _NEW.format(reference):
            print(f"{reference} is new")
            return []
        return [f"cannot tell whether {reference} exists: {json.dumps(err.strip()[:500])}"]
    if out.strip() != digest:
        return [f"{reference} exists with {json.dumps(out.strip()[:100])}, not {digest}"]
    print(f"{reference} exists with the same digest")
    return []


def manifest(raw: bytes, package: bytes, digest: str, artifact_type: str) -> list[str]:
    try:
        data = json.loads(raw)
    except ValueError:
        data = None
    if not isinstance(data, dict):
        return ["the manifest is not a JSON object"]
    problems = []
    if _sha256(raw) != digest:
        problems.append("the manifest does not have the digest of the layout")
    if data.get("artifactType") != artifact_type:
        problems.append("artifactType")
    layers = data.get("layers")
    if not isinstance(layers, list) or len(layers) != 1 or not isinstance(layers[0], dict):
        problems.append("not exactly one layer")
    elif (layers[0].get("mediaType"), layers[0].get("digest"), layers[0].get("size")) != (
        "archive/zip",
        _sha256(package),
        len(package),
    ):
        problems.append("the layer is not the zip that was checked")
    return problems


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        if len(args) == 6 and args[0] == "existing" and _DIGEST.fullmatch(args[2]):
            out, err = (Path(name).read_text(encoding="utf-8") for name in args[4:6])
            problems = existing(args[1], args[2], args[3], out, err)
        elif len(args) == 5 and args[0] == "manifest" and _DIGEST.fullmatch(args[3]):
            raw, package = Path(args[1]).read_bytes(), Path(args[2]).read_bytes()
            problems = manifest(raw, package, args[3], args[4])
        else:
            problems = ["usage: release_check.py existing|manifest ..., with a sha256 digest"]
    except (OSError, UnicodeError) as exc:
        problems = [json.dumps(str(exc))]
    for problem in problems:
        print(f"::error title=release::{problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
