import sys
from pathlib import Path

import pytest

from modcheck.findings import ToolError
from modcheck.isolation import CLOSED, Isolation, isolated_env

# The isolated tofu init of berthkit: exactly these 17 variables.
BERTHKIT = {
    "HOME", "USERPROFILE", "TF_CLI_CONFIG_FILE", "AWS_CONFIG_FILE", "AWS_SHARED_CONFIG_FILE",
    "AWS_SHARED_CREDENTIALS_FILE", "AWS_EC2_METADATA_DISABLED",
    "AWS_EC2_METADATA_SERVICE_ENDPOINT", "AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_STS",
    "AWS_ENDPOINT_URL_KMS", "AWS_ENDPOINT_URL_S3", "AWS_ENDPOINT_URL_IAM",
    "AWS_ENDPOINT_URL_DYNAMODB", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
}  # fmt: skip
ADDED = {
    "TF_PLUGIN_CACHE_DIR", "TFLINT_PLUGIN_DIR", "TFLINT_DISABLE_VERSION_CHECK",
    "CHECKPOINT_DISABLE", "TF_IN_AUTOMATION", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME",
    "TEMP", "TMP", "TMPDIR", "PATH",
}  # fmt: skip
LEAKS = ["AWS_ACCESS_KEY_ID", "AWS_PROFILE", "SCW_SECRET_KEY", "TF_ENCRYPTION", "TF_CLI_ARGS"]
LEAKS += ["TF_CLI_ARGS_init", "CKV_EXTERNAL_MODULES_PATH", "TFLINT_CONFIG_FILE", "TF_VAR_x"]


def test_the_environment_is_exactly_the_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in LEAKS:
        monkeypatch.setenv(name, "leak")
    env = isolated_env(tmp_path / "root", tmp_path / "cache")
    windows = {"SYSTEMROOT"} if sys.platform == "win32" else set()
    assert set(env) == BERTHKIT | ADDED | windows
    assert "leak" not in env.values()
    home = Path(env["HOME"])
    assert env["USERPROFILE"] == env["APPDATA"] == str(home)
    assert list(home.iterdir()) == [] and home != Path.home()
    assert not Path(env["AWS_SHARED_CREDENTIALS_FILE"]).exists()
    endpoints = [v for k, v in env.items() if "ENDPOINT" in k or k.endswith("_PROXY")]
    assert set(endpoints) == {CLOSED, ""} and CLOSED == "http://127.0.0.1:1"


def test_offline_providers_come_only_from_the_mirror(tmp_path: Path) -> None:
    env = isolated_env(tmp_path / "root", tmp_path / "cache")
    config = Path(env["TF_CLI_CONFIG_FILE"]).read_text(encoding="utf-8")
    assert "filesystem_mirror" in config and (tmp_path / "cache" / "mirror").as_posix() in config
    assert "direct" not in config


def test_prepare_reaches_the_registry_without_the_closed_proxy(tmp_path: Path) -> None:
    env = isolated_env(tmp_path / "root", tmp_path / "cache", offline=False)
    assert not {"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"} & set(env)
    assert Path(env["TF_CLI_CONFIG_FILE"]).read_text(encoding="utf-8") == ""
    assert env["AWS_ENDPOINT_URL_STS"] == CLOSED


def test_a_process_past_its_timeout_is_an_error(tmp_path: Path) -> None:
    runner = Isolation(tmp_path / "root", tmp_path / "cache")
    with pytest.raises(ToolError, match="took longer than"):
        runner.run([sys.executable, "-c", "import time; time.sleep(30)"], tmp_path, 0.5)
    with pytest.raises(ToolError, match="cannot start"):
        runner.run([str(tmp_path / "no-such-tool")], tmp_path, 5)
    done = runner.run([sys.executable, "-c", "import os; print(sorted(os.environ))"], tmp_path, 60)
    assert done.code == 0 and "TF_IN_AUTOMATION" in done.stdout and "leak" not in done.stdout
