"""The one place that starts processes: an environment built from nothing, with a timeout.

Nothing of the environment of modcheck reaches a tool: no credentials, no TF_*, CKV_* or
TFLINT_* settings, no home directory. A closed port is not a guarantee (a tool run by module
code could ignore the proxy, and a local process could open the port); the guarantee is
that no module code runs before the static checks and that no credentials are there.
"""

import os
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from modcheck.findings import ToolError

CLOSED = "http://127.0.0.1:1"
AWS_ENDPOINTS = tuple(
    f"AWS_ENDPOINT_URL{s}" for s in ("", "_STS", "_KMS", "_S3", "_IAM", "_DYNAMODB")
)
PROXIES = ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY")


def isolated_env(root: Path, cache: Path, *, offline: bool = True) -> dict[str, str]:
    """The whole environment of every tool. Offline, providers come only from the mirror."""
    home, tmp, config = root / "home", root / "tmp", root / "tofu.rc"
    for directory in (home, tmp, cache / "plugin-cache"):
        directory.mkdir(parents=True, exist_ok=True)
    mirror = (cache / "mirror").as_posix()
    config.write_text(
        f'provider_installation {{\n  filesystem_mirror {{\n    path    = "{mirror}"\n'
        '    include = ["registry.opentofu.org/*/*"]\n  }\n}\n'
        if offline
        else "",
        encoding="utf-8",
        newline="\n",
    )
    missing = str(home / "no-such-file")
    env = {
        "HOME": str(home),
        "USERPROFILE": str(home),
        "TF_CLI_CONFIG_FILE": str(config),
        "AWS_CONFIG_FILE": missing,
        "AWS_SHARED_CONFIG_FILE": missing,
        "AWS_SHARED_CREDENTIALS_FILE": missing,
        "AWS_EC2_METADATA_DISABLED": "true",
        "AWS_EC2_METADATA_SERVICE_ENDPOINT": CLOSED,
        **dict.fromkeys(AWS_ENDPOINTS, CLOSED),
        "HTTP_PROXY": CLOSED,
        "HTTPS_PROXY": CLOSED,
        "NO_PROXY": "",
        # Beyond the isolated tofu init of berthkit: caches, update checks and the
        # directories tools write to.
        "TF_PLUGIN_CACHE_DIR": str(cache / "plugin-cache"),
        "TFLINT_PLUGIN_DIR": str(cache / "tflint-plugins"),
        "TFLINT_DISABLE_VERSION_CHECK": "1",
        "CHECKPOINT_DISABLE": "1",
        "TF_IN_AUTOMATION": "1",
        "APPDATA": str(home),
        "LOCALAPPDATA": str(home),
        "XDG_CONFIG_HOME": str(home),
        "TEMP": str(tmp),
        "TMP": str(tmp),
        "TMPDIR": str(tmp),
    }
    if sys.platform == "win32":
        system_root = os.environ.get("SYSTEMROOT", r"C:\Windows")
        env["SYSTEMROOT"] = system_root
        env["PATH"] = str(Path(system_root) / "System32")
    else:
        env["PATH"] = "/usr/bin:/bin"
    if not offline:  # only the registry of providers, for the mirror
        for name in PROXIES:
            del env[name]
    return env


@dataclass(frozen=True)
class Result:
    code: int
    stdout: str
    stderr: str


class Runner(Protocol):
    def run(self, argv: Sequence[str], cwd: Path, timeout: float) -> Result: ...


class Isolation:
    """Runs a tool with the isolated environment, in a directory the caller chooses."""

    def __init__(self, root: Path, cache: Path, *, offline: bool = True) -> None:
        self.env = isolated_env(root, cache, offline=offline)

    def run(self, argv: Sequence[str], cwd: Path, timeout: float) -> Result:
        name = Path(argv[0]).name
        try:
            done = subprocess.run(
                list(argv),
                cwd=cwd,
                env=self.env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ToolError(f"{name} took longer than {timeout:.0f} s") from exc
        except OSError as exc:
            raise ToolError(f"cannot start {name}: {exc.strerror or exc}") from exc
        out, err = (data.decode("utf-8", errors="replace") for data in (done.stdout, done.stderr))
        return Result(done.returncode, out, err)
