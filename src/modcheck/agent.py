"""The one module that imports berthkit, the tool these modules are written for.

From it modcheck takes the types no module may use (part of the type check of modules),
the Scaleway access key pattern of the gitleaks rule, and the tool lock with the check of
installed tools. tests/test_repository.py holds these names, so a rename in berthkit fails here.
"""

import os
from pathlib import Path

from infra.adapters.tools import checkov_env
from infra.adapters.tools.doctor import check_tools, checkov_on_path
from infra.adapters.tools.lock import ToolName, current_platform, load_lock
from infra.domain.catalog.allowed_types import TYPE_MODES, forbidden_reason
from infra.domain.tenancy.secrets import SCALEWAY_ACCESS_KEY, scan_text

from modcheck.findings import ToolError

__all__ = [
    "SCALEWAY_ACCESS_KEY",
    "TYPE_MODES",
    "current_platform",
    "forbidden_reason",
    "load_lock",
    "scan_text",
    "verified_tools",
]

ARCHIVES: tuple[ToolName, ...] = ("conftest", "tflint", "tflint-ruleset-aws", "tofu")
# How berthkit starts Checkov: the interpreter of its environment, isolated (-I).
CHECKOV_MODULE = ("-I", "-W", "ignore::SyntaxWarning", "-m", "checkov.main")


def verified_tools(bin_dir: Path, plugin_dir: Path) -> dict[str, list[str]]:
    """The command prefix of each tool, after its check against the lock; nothing runs.

    Archives: the sha256 of the file in bin_dir (the tflint ruleset in plugin_dir). Checkov:
    its environment equals the hash-pinned lock of berthkit, which pins its version, so no
    version probe is needed. A missing or different tool raises ToolError.
    """
    lock = load_lock()
    saved = os.environ.get("TFLINT_PLUGIN_DIR")
    os.environ["TFLINT_PLUGIN_DIR"] = str(plugin_dir)  # where berthkit looks for the ruleset
    try:
        checks = check_tools(lock, ARCHIVES, path_env=str(bin_dir))
    finally:
        if saved is None:
            del os.environ["TFLINT_PLUGIN_DIR"]
        else:
            os.environ["TFLINT_PLUGIN_DIR"] = saved
    tools: dict[str, list[str]] = {}
    for check in checks:
        if check.status != "ok" or check.path is None:
            raise ToolError(check.finding.message if check.finding else f"{check.name}: missing")
        tools[check.name] = [str(check.path)]
    version = lock.tools["checkov"].version
    known = checkov_env.script_in(checkov_env.default_location(version))
    script = checkov_on_path(str(bin_dir)) or known
    try:
        environment = checkov_env.verify(script, checkov_env.shipped_lock_text())
    except (checkov_env.EnvironmentMismatch, ValueError, OSError) as exc:
        message = f"checkov {version}: {script} is not an environment built from the lock"
        raise ToolError(f"{message} ({exc}); run `infra tools install`") from exc
    tools["checkov"] = [str(environment.python), *CHECKOV_MODULE]
    return tools
