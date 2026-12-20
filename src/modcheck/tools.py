"""The files of this repository the checks use, the provider mirror and the OPA version."""

import json
import re
from pathlib import Path

from modcheck.findings import ToolError
from modcheck.isolation import Runner

ROOT = Path(__file__).resolve().parents[2]
TFLINT_CONFIG = ROOT / ".tflint.hcl"
PROVIDERS_LOCK = ROOT / "providers.lock.hcl"
CAPABILITIES = ROOT / "policy-capabilities.json"
# The OPA inside the pinned Conftest; policy-capabilities.json is built for it.
OPA_VERSION = "1.21.1"
BUILTIN = "terraform.io/builtin/"
_BLOCK = re.compile(r'^provider "([^"]+)" \{\n.*?^\}\n', re.MULTILINE | re.DOTALL)
_VERSION = re.compile(r'^  version += "([0-9.]+)"$', re.MULTILINE)


def lock_blocks(text: str) -> dict[str, str]:
    """Each provider block of a lock file, by its address."""
    return {match.group(1): match.group(0) for match in _BLOCK.finditer(text)}


def trimmed_lock(text: str, addresses: set[str]) -> str:
    """The lock with only the providers the module needs (init -lockfile=readonly rejects
    a lock with more); an address missing from it then fails init."""
    blocks = lock_blocks(text)
    return "\n".join(blocks[address] for address in sorted(addresses) if address in blocks)


def synthetic_config(text: str) -> str:
    """required_providers with the exact version of each provider of the lock."""
    entries = []
    for index, (address, block) in enumerate(sorted(lock_blocks(text).items())):
        version = _VERSION.search(block)
        if version is None:
            raise ToolError(f"{PROVIDERS_LOCK.name}: {address} has no version")
        entries.append(
            f'    p{index} = {{\n      source  = "{address}"\n'
            f'      version = "{version.group(1)}"\n    }}\n'
        )
    return "terraform {\n  required_providers {\n" + "".join(entries) + "  }\n}\n"


def build_mirror(runner: Runner, tofu: list[str], cache: Path, work: Path, platform: str) -> None:
    """The mirror for the providers of the lock, from a configuration written here: never
    from a module directory. tofu checks each package against the lock it is given."""
    text = PROVIDERS_LOCK.read_text(encoding="utf-8")
    work.mkdir()
    (work / "versions.tf").write_text(synthetic_config(text), encoding="utf-8", newline="\n")
    (work / ".terraform.lock.hcl").write_text(text, encoding="utf-8", newline="\n")
    argv = [*tofu, "providers", "mirror", f"-platform={platform}", str(cache / "mirror")]
    result = runner.run(argv, work, 900.0)
    if result.code != 0:
        raise ToolError(f"tofu providers mirror ended with code {result.code}: {result.stderr}")


def check_mirror(cache: Path, platform: str) -> None:
    """Each provider of the lock is in the mirror with its archive for this platform; an
    interrupted prepare or a cache of another system is an error, not a finding of a module."""
    for address, block in sorted(lock_blocks(PROVIDERS_LOCK.read_text(encoding="utf-8")).items()):
        folder, version = cache / "mirror" / address, _VERSION.search(block)
        try:
            index = json.loads((folder / f"{version.group(1) if version else ''}.json").read_text())
            archive = folder / index["archives"][platform]["url"]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            missing = f"{address} for {platform}"
            raise ToolError(f"{missing} is not in the mirror; run modcheck prepare") from exc
        if not archive.is_file():
            raise ToolError(f"{archive.name} is not in the mirror; run modcheck prepare")


def check_opa(runner: Runner, conftest: list[str], neutral: Path) -> None:
    """The OPA of Conftest is the one policy-capabilities.json was built for."""
    result = runner.run([*conftest, "--version"], neutral, 30.0)
    found = re.search(r"^OPA: v?(\S+)$", result.stdout, re.MULTILINE)
    if result.code != 0 or found is None or found.group(1) != OPA_VERSION:
        seen = found.group(1) if found else "no version"
        raise ToolError(f"conftest has OPA {seen}; {CAPABILITIES.name} is for OPA {OPA_VERSION}")
