"""The contract of the four workflows: ci.yml with its ci-ok gate, macos-weekly.yml with the
same tests on macOS, release.yml, the only place that can write a package, and verify.yml,
which only reads (CONTRIBUTING.md)."""

import ast
import hashlib
import re
import tomllib
from pathlib import Path
from typing import Any

import pytest
from ruamel.yaml import YAML

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
SCRIPTS = sorted((ROOT / ".github" / "scripts").glob("*.py"))
# The contract with the module lock of berthkit (CONTRIBUTING.md, Releases).
TAG = r"^(aws|scaleway)/[a-z0-9][a-z0-9-]{1,62}/v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$"
CONTRACT = {
    "TAG_PATTERN": TAG,
    "OCI_REPOSITORY": "ghcr.io/berthkit/infra-modules",
    "REPOSITORY": "berthkit/infra-modules",
    "SIGNER_WORKFLOW": "berthkit/infra-modules/.github/workflows/release.yml",
}
VERIFY = (
    'gh attestation verify "oci://$OCI_REPOSITORY@$DIGEST" --repo "$REPOSITORY"'
    ' --signer-workflow "$SIGNER_WORKFLOW" --predicate-type https://slsa.dev/provenance/v1'
    ' --deny-self-hosted-runners "$@"'
)
# Before a new entry: check that the action does not save or upload files of the run.
ACTIONS = {"actions/checkout", "astral-sh/setup-uv", "actions/attest"}
# Actions that keep or publish files of a run; the cache of modcheck holds data of AWS,
# which never leaves the run. setup-uv is not here, yet in ci.yml it saves the cache of uv,
# $RUNNER_TEMP/setup-uv-cache: a sibling of the cache of modcheck, never the same directory.
STORES = ("actions/cache", "actions/upload-artifact", "actions/upload-pages-artifact")
# No cache-local-path or another input that saves a directory of the run.
UV_WITH = {"version", "checksum", "python-version", "enable-cache"}
WRITE = {
    "contents": "read",
    "packages": "write",
    "id-token": "write",
    "attestations": "write",
    "artifact-metadata": "write",
}
RELEASE_STEPS = [
    "not before the date of ORAS",
    "the tag",
    "actions/checkout",
    "the commit of the tag is on main and has the module",
    "astral-sh/setup-uv",
    "uv sync --locked",
    "the tools and the provider mirror",
    "the package is the tree of the commit",
    "modcheck on the package",
    "ORAS, checked by its sum and its attestation",
    "the package as an OCI layout",
    "log in to GHCR",
    "an existing OCI tag keeps its digest",
    "push the package",
    "the manifest in the registry is the package",
    "actions/attest",
    "the attestation passes the check of the module lock",
    "summary",
]
VERIFY_STEPS = [
    "the tag",
    "actions/checkout",
    "the commit of the tag",
    "the digest of the OCI tag, without credentials",
    "the attestation passes the check of the module lock",
    "astral-sh/setup-uv",
    "uv sync --locked",
    "the tools of berthkit",
    "tofu init of the package, without credentials",
    "summary",
]
# The keys of a step; if: would turn a check off, env: would change a value of the job.
STEP_KEYS = {"name", "run", "uses", "with", "env"}
STEP_IF = {("ci.yml", "test", "core.autocrlf=true (.gitattributes keeps the checkout LF)")}
STEP_ENV = {
    "ci.yml": {"NEEDS", "GITLEAKS_VERSION", "GITLEAKS_SHA256"},
    "macos-weekly.yml": set(),
    "release.yml": {"GH_TOKEN"},
    "verify.yml": {"GH_TOKEN"},
}
# The keys of the jobs; the values of if: of ci-ok and publish have their own tests.
JOB_KEYS = {"name", "runs-on", "timeout-minutes", "env", "steps"}
JOBS = {
    ("ci.yml", "lint"): JOB_KEYS,
    ("ci.yml", "test"): JOB_KEYS | {"strategy"},
    ("ci.yml", "ci-ok"): (JOB_KEYS - {"env"}) | {"if", "needs"},
    ("macos-weekly.yml", "test-macos"): JOB_KEYS,
    ("release.yml", "publish"): JOB_KEYS | {"if", "environment", "permissions"},
    ("verify.yml", "verify"): JOB_KEYS,
}
# The names under $RUNNER_TEMP in the jobs that run modcheck prepare. The bare directory
# holds the cache, so no command there gets it (lint has no cache and unpacks gitleaks).
TEMP_NAMES = {
    ("ci.yml", "test"): {"bin", "cache"},
    ("macos-weekly.yml", "test-macos"): {"bin", "cache"},
    ("release.yml", "publish"): {"bin", "cache", "release", "package-tree", "layout"}
    | {"oras.tar.gz", "oras", "existing.out", "existing.err", "manifest.json"}
    | {"other-ref.txt", "other-commit.txt"},
}
# .. as a part of a path, not the range of git log a..b.
UP = re.compile(r"\.\./|/\.\.|(?<![\w.})])\.\.(?![\w.])")
# The lines with runner.temp, however an expression spells it.
RUNNER = re.compile(r".*runner\s*(?:\[|\.\s*(?:temp|\*)).*", re.IGNORECASE)
# sha256 of the run: blocks of publish and verify, joined by NUL (Z1.4.1b, review S11): an
# edit of any line of them changes this value in the same diff, for a person to read.
RUN_SHA256 = {
    ("release.yml", "publish"): "d8ee8d077123d63af8603798a06684bb033f257a98a6ce5829bceda3b07e8b51",
    ("verify.yml", "verify"): "e932f5fc09479be35336c62bbd87d25d486f2c363714d5122569ffaaa1a1c698",
}
# A line of run: that would let a failed check pass.
QUIET = re.compile(r"\|\|\s*(true\b|:)|&&\s*false\b|set \+[a-z]*[eo]|\bexit 0\b|sys\.exit\(0\)")
CAUGHT = re.compile(r"\|\| \w+=\$\?$")
JOINED = re.compile(r"if !? ?\[.+\] \|\| !? ?\[.+\]; then")
# Each check, line by line, as it stands in run: (an edit of a check changes its line).
CHECKS = {
    ("ci.yml", "lint", "gitleaks"): ['echo "${GITLEAKS_SHA256}  ${archive}" | sha256sum -c -'],
    ("release.yml", "publish", "not before the date of ORAS"): [
        'if [ "$(date -u +%s)" -lt "$(date -u -d "$NOT_BEFORE" +%s)" ]; then'
    ],
    ("release.yml", "publish", "the tag"): [
        'if ! [[ "$GIT_TAG" =~ $TAG_PATTERN ]]; then',
        'if [ "$GITHUB_REF" != "refs/tags/$GIT_TAG" ]'
        ' || ! [[ "$GITHUB_SHA" =~ ^[0-9a-f]{40}$ ]]; then',
    ],
    ("release.yml", "publish", "the commit of the tag is on main and has the module"): [
        'if [ "$(git rev-parse --verify "refs/tags/$GIT_TAG^{commit}")" != "$GITHUB_SHA" ]; then',
        'if ! git merge-base --is-ancestor "$GITHUB_SHA" refs/remotes/origin/main; then',
        'if [ "$(git cat-file -t "$GITHUB_SHA:$MODULE")" != "tree" ]; then',
    ],
    ("release.yml", "publish", "the tools and the provider mirror"): [
        'uv run --locked modcheck prepare --bin-dir "$RUNNER_TEMP/bin" --cache "$RUNNER_TEMP/cache"'
    ],
    ("release.yml", "publish", "the package is the tree of the commit"): [
        'python3 -I .github/scripts/package_check.py "$RUNNER_TEMP/package-tree" "$GITHUB_SHA"'
    ],
    ("release.yml", "publish", "modcheck on the package"): [
        'uv run --locked modcheck check --bin-dir "$RUNNER_TEMP/bin" --cache "$RUNNER_TEMP/cache"'
        ' --repo "$RUNNER_TEMP/package-tree" "$MODULE"'
    ],
    ("release.yml", "publish", "ORAS, checked by its sum and its attestation"): [
        'echo "${ORAS_SHA256}  ${archive}" | sha256sum -c -',
        'gh attestation verify "$archive" --repo oras-project/oras \\',
        '--signer-workflow "$ORAS_SIGNER" --source-ref "refs/tags/v${ORAS_VERSION}" \\',
        "--deny-self-hosted-runners",
    ],
    ("release.yml", "publish", "the package as an OCI layout"): [
        'SOURCE_DATE_EPOCH="$(git log -1 --format=%ct "$GITHUB_SHA")"',
        "export SOURCE_DATE_EPOCH",
        'if ! [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then',
    ],
    ("release.yml", "publish", "an existing OCI tag keeps its digest"): [
        '"$ORAS" resolve "$OCI_REPOSITORY:$OCI_TAG" > "$RUNNER_TEMP/existing.out" \\',
        '2> "$RUNNER_TEMP/existing.err" || code=$?',
        'python3 -I .github/scripts/release_check.py existing "$OCI_REPOSITORY:$OCI_TAG" \\',
        '"$DIGEST" "$code" "$RUNNER_TEMP/existing.out" "$RUNNER_TEMP/existing.err"',
    ],
    ("release.yml", "publish", "the manifest in the registry is the package"): [
        'python3 -I .github/scripts/release_check.py manifest "$RUNNER_TEMP/manifest.json" \\',
        '"$RUNNER_TEMP/release/$PACKAGE" "$DIGEST" "$ARTIFACT_TYPE"',
    ],
    ("release.yml", "publish", "the attestation passes the check of the module lock"): [
        'verify --source-digest "$GITHUB_SHA" --source-ref "refs/tags/$GIT_TAG"',
        'if [ "$other_ref" = 0 ] || [ "$other_commit" = 0 ]; then',
        'if ! grep -qF "$REF_REFUSED refs/heads/main, got " "$RUNNER_TEMP/other-ref.txt"; then',
        'if ! grep -qF "$DIGEST_REFUSED $tree, got " "$RUNNER_TEMP/other-commit.txt"; then',
    ],
    ("verify.yml", "verify", "the commit of the tag"): [
        'git fetch --no-tags origin "+refs/heads/main:refs/remotes/origin/main" \\',
        'if ! git merge-base --is-ancestor "$commit" refs/remotes/origin/main; then',
    ],
    ("verify.yml", "verify", "the attestation passes the check of the module lock"): [
        'verify --source-digest "$COMMIT" --source-ref "refs/tags/$GIT_TAG"',
        'if [ "$other_ref" = 0 ]; then',
        'if ! grep -qF "$REF_REFUSED refs/heads/main, got " "$RUNNER_TEMP/other-ref.txt"; then',
    ],
    ("verify.yml", "verify", "tofu init of the package, without credentials"): [
        'test -f ".terraform/modules/package/$MODULE/versions.tf"'
    ],
}
# Every line of run: that names the cache of modcheck or its tflint plugins, in order.
CACHE = re.compile("cache|TFLINT_PLUGIN_DIR", re.IGNORECASE)
PATHS = 'export PATH="$RUNNER_TEMP/bin:$PATH" TFLINT_PLUGIN_DIR="$RUNNER_TEMP/cache/tflint-plugins"'
TEST_LINES = [
    'echo "INFRA_CACHE=$RUNNER_TEMP/cache" >> "$GITHUB_ENV"',
    'echo "TFLINT_PLUGIN_DIR=$RUNNER_TEMP/cache/tflint-plugins" >> "$GITHUB_ENV"',
    'uv run --locked modcheck prepare --bin-dir "$INFRA_BIN" --cache "$INFRA_CACHE"',
    'uv run --locked modcheck check --bin-dir "$INFRA_BIN" --cache "$INFRA_CACHE"',
    "uv run --locked pytest -q -rs -m tools --require-tools"
    ' "--bin-dir=$INFRA_BIN" "--cache=$INFRA_CACHE"',
]
CACHE_LINES = {
    ("ci.yml", "test"): TEST_LINES,
    ("macos-weekly.yml", "test-macos"): TEST_LINES,
    ("release.yml", "publish"): [
        PATHS,
        *CHECKS["release.yml", "publish", "the tools and the provider mirror"],
        *CHECKS["release.yml", "publish", "modcheck on the package"],
    ],
    ("verify.yml", "verify"): [PATHS],
}


def load(name: str) -> dict[str, Any]:
    data = YAML(typ="safe").load((WORKFLOWS / name).read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def steps(name: str, job: str) -> list[dict[str, Any]]:
    found = load(name)["jobs"][job]["steps"]
    assert isinstance(found, list)
    return found


def label(step: dict[str, Any]) -> str:
    return str(step.get("name") or step.get("uses", "").split("@")[0] or step["run"])


def by_name(name: str, job: str) -> dict[str, dict[str, Any]]:
    return {label(step): step for step in steps(name, job)}


def all_steps() -> list[tuple[str, str, dict[str, Any]]]:
    return [
        (path.name, job, step)
        for path in sorted(WORKFLOWS.glob("*.yml"))
        for job, body in load(path.name)["jobs"].items()
        for step in body["steps"]
    ]


def test_the_workflows_are_these_four() -> None:
    # release.yml is part of every attestation (--signer-workflow): never rename it.
    assert sorted(path.name for path in WORKFLOWS.iterdir()) == [
        "ci.yml",
        "macos-weekly.yml",
        "release.yml",
        "verify.yml",
    ]


def test_actions_are_pinned_by_commit_and_from_the_allow_list() -> None:
    for name, job, step in all_steps():
        if "uses" in step:
            action, _, ref = step["uses"].partition("@")
            assert action in ACTIONS and re.fullmatch("[0-9a-f]{40}", ref), (name, job)


def test_no_cache_or_artifact_action_is_used() -> None:
    used = {step["uses"].lower() for _, _, step in all_steps() if "uses" in step}
    assert not [action for action in used | ACTIONS if action.startswith(STORES)]


def test_nothing_moves_the_cache_that_setup_uv_saves() -> None:
    # setup-uv takes the directory it saves from these too, not only from its inputs.
    for path in WORKFLOWS.glob("*.yml"):
        assert "UV_CACHE_DIR" not in path.read_text(encoding="utf-8").upper(), path.name
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert "cache-dir" not in project["tool"]["uv"]
    found = [path.relative_to(ROOT) for path in ROOT.rglob("uv.toml")]
    assert not [path for path in found if not path.parts[0].startswith(".venv")]


def test_only_the_listed_lines_name_the_cache_of_modcheck() -> None:
    found: dict[tuple[str, str], list[str]] = {}
    for name, job, step in all_steps():
        lines = [line.strip() for line in step.get("run", "").splitlines()]
        if named := [line for line in lines if CACHE.search(line)]:
            found.setdefault((name, job), []).extend(named)
    for key in sorted(found.keys() | CACHE_LINES.keys()):
        lines, listed = found.get(key, []), CACHE_LINES.get(key, [])
        assert lines == listed, (key, "not in both", sorted(set(lines) ^ set(listed)))


def test_jobs_with_the_cache_use_only_listed_names_under_the_runner_temp() -> None:
    runs = {
        (path.name, job): "\n".join(step.get("run", "") for step in body["steps"])
        for path in WORKFLOWS.glob("*.yml")
        for job, body in load(path.name)["jobs"].items()
    }
    assert {key for key, run in runs.items() if "modcheck prepare" in run} == set(TEMP_NAMES)
    for key, names in TEMP_NAMES.items():
        found: set[str] = set()
        for line in runs[key].splitlines():
            named = re.findall(r"\$RUNNER_TEMP/([\w.-]+)", line)
            assert len(named) == line.count("RUNNER_TEMP"), (key, "bare or another form", line)
            assert set(named) <= names, (key, "a name not in TEMP_NAMES", line)
            assert not UP.search(line), (key, ".. can reach the bare directory", line)
            found.update(named)
        assert found == names, key
    for path in WORKFLOWS.glob("*.yml"):
        assert not RUNNER.findall(path.read_text(encoding="utf-8")), path.name


def test_no_trigger_runs_code_of_a_fork_with_secrets() -> None:
    triggers = {path.name: set(load(path.name)["on"]) for path in WORKFLOWS.glob("*.yml")}
    assert triggers == {
        "ci.yml": {"pull_request", "workflow_dispatch"},
        "macos-weekly.yml": {"schedule", "workflow_dispatch"},
        "release.yml": {"push"},
        "verify.yml": {"workflow_dispatch"},
    }
    for path in WORKFLOWS.glob("*.yml"):
        text = path.read_text(encoding="utf-8")
        assert "pull_request_target" not in text and "workflow_run" not in text


def test_every_checkout_drops_its_credentials() -> None:
    checkouts = [s for _, _, s in all_steps() if s.get("uses", "").startswith("actions/checkout@")]
    assert len(checkouts) == 6  # lint, test, ci-ok, macOS, publish, verify
    assert all(step["with"]["persist-credentials"] is False for step in checkouts)


def test_no_run_block_interpolates_an_expression() -> None:
    # Values reach the shell through env:, never through ${{ }} in run: (untrusted data).
    for name, job, step in all_steps():
        assert "${{" not in step.get("run", ""), (name, job, label(step))


def test_no_job_or_step_fails_quietly_and_every_job_has_a_timeout() -> None:
    for path in WORKFLOWS.glob("*.yml"):
        assert load(path.name)["defaults"] == {"run": {"shell": "bash"}}  # bash -eo pipefail
        for job, body in load(path.name)["jobs"].items():
            assert isinstance(body.get("timeout-minutes"), int), (path.name, job)
            assert "continue-on-error" not in body
            assert all("continue-on-error" not in step for step in body["steps"])


def test_no_run_block_ignores_an_exit_code() -> None:
    # || only keeps an exit code (|| code=$?) or joins two tests of an if; an error ends
    # the step (exit 1 after each ::error line).
    for name, job, step in all_steps():
        assert "shell" not in step, (name, job, label(step))
        lines = [line.strip() for line in step.get("run", "").splitlines()]
        for number, line in enumerate(lines):
            where = (name, label(step), line)
            assert not QUIET.search(line), where
            assert "||" not in line or CAUGHT.search(line) or JOINED.fullmatch(line), where
            if line.startswith('echo "::error'):
                assert lines[number + 1] == "exit 1", where


@pytest.mark.parametrize(("name", "job", "step"), sorted(CHECKS))
def test_each_check_is_a_whole_line(name: str, job: str, step: str) -> None:
    run = by_name(name, job)[step]["run"]
    lines = {line.strip() for line in run.splitlines()}
    assert set(CHECKS[name, job, step]) <= lines, set(CHECKS[name, job, step]) - lines


def test_every_setup_uv_checks_the_sum_of_uv() -> None:
    found = [(n, j, s) for n, j, s in all_steps() if s.get("uses", "").startswith("astral-sh/")]
    assert len(found) == 5  # lint, test, macOS, publish, verify
    for name, job, step in found:
        assert step["with"]["version"] == "0.13.7", (name, job)
        assert step["with"]["checksum"] == "${{ env.INFRA_UV_SHA256 }}", (name, job)
        assert set(step["with"]) <= UV_WITH, (name, job)
        if name == "ci.yml":  # no key: the default saves the cache of uv, on purpose
            assert "enable-cache" not in step["with"], (name, job)
        else:
            assert step["with"].get("enable-cache") is False, (name, job)
        body = load(name)["jobs"][job]
        rows = body.get("strategy", {}).get("matrix", {}).get("include", [])
        sums = [row["uv_sha256"] for row in rows] or [body["env"]["INFRA_UV_SHA256"]]
        assert all(re.fullmatch("[0-9a-f]{64}", value) for value in sums), (name, job)


def test_the_token_never_reaches_a_command_line() -> None:
    login = 'printf \'%s\' "$GH_TOKEN" | "$ORAS" login ghcr.io --username "$GITHUB_ACTOR"'
    login += " --password-stdin"
    found = [line.strip() for _, _, s in all_steps() for line in s.get("run", "").splitlines()]
    assert [line for line in found if "TOKEN" in line] == [login]


def test_only_publish_can_write() -> None:
    for name in ("ci.yml", "macos-weekly.yml", "verify.yml"):
        assert load(name)["permissions"] == {"contents": "read"}, name
    assert load("release.yml")["permissions"] == {}
    for path in WORKFLOWS.glob("*.yml"):
        for job, body in load(path.name)["jobs"].items():
            expected = WRITE if (path.name, job) == ("release.yml", "publish") else None
            assert body.get("permissions") == expected, (path.name, job)
            assert ("environment" in body) == (expected is not None)
    assert load("release.yml")["jobs"]["publish"]["environment"] == "release"


def test_the_token_reaches_only_the_steps_that_need_it() -> None:
    found = {
        (name, label(step))
        for name, _, step in all_steps()
        if "github.token" in str(step.get("env", {})) or "secrets." in str(step)
    }
    assert found == {
        ("release.yml", "ORAS, checked by its sum and its attestation"),
        ("release.yml", "log in to GHCR"),
        ("release.yml", "the attestation passes the check of the module lock"),
        ("verify.yml", "the attestation passes the check of the module lock"),
    }


# --- ci.yml ------------------------------------------------------------------------------


def test_ci_runs_on_pull_requests_and_by_hand_only() -> None:
    on = load("ci.yml")["on"]
    assert on["pull_request"] == {"types": ["opened", "synchronize", "reopened"]}
    assert on["workflow_dispatch"] is None


def test_the_gate_needs_every_other_job_and_always_runs() -> None:
    jobs = load("ci.yml")["jobs"]
    assert set(jobs) == {"lint", "test", "ci-ok"}
    assert jobs["ci-ok"]["needs"] == ["lint", "test"] and jobs["ci-ok"]["if"] == "always()"
    assert [name for name, job in jobs.items() if "if" in job] == ["ci-ok"]
    checkout, script = jobs["ci-ok"]["steps"]
    assert checkout["with"] == {
        "persist-credentials": False,
        "sparse-checkout": ".github/scripts",
        "sparse-checkout-cone-mode": False,
    }
    assert script["run"] == "python3 -I .github/scripts/ci_ok.py"
    assert script["env"] == {"NEEDS": "${{ toJSON(needs) }}"}


def test_lint_runs_the_linters_zizmor_and_gitleaks_on_the_whole_history() -> None:
    lint = by_name("ci.yml", "lint")
    runs = [step.get("run", "") for step in lint.values()]
    assert lint["actions/checkout"]["with"]["fetch-depth"] == 0
    for command in ("ruff check", "ruff format --check", "mypy", "zizmor --offline"):
        assert f"uv run --locked {command}" in "\n".join(runs)
    assert "--ignore-gitleaks-allow" in lint["gitleaks"]["run"]
    assert "sha256sum -c" in lint["gitleaks"]["run"]
    assert "gitleaks catches an AWS and a Scaleway key (proof)" in lint


def test_the_tests_and_modcheck_run_on_linux_and_windows_without_skips() -> None:
    matrix = load("ci.yml")["jobs"]["test"]["strategy"]["matrix"]
    assert matrix["os"] == ["ubuntu-24.04", "windows-2025"]
    assert [row["os"] for row in matrix["include"]] == matrix["os"]
    named = by_name("ci.yml", "test")
    assert named["modcheck check"]["run"].startswith("uv run --locked modcheck check ")
    assert "-m tools --require-tools" in named["tool tests"]["run"]
    assert list(named).index("unit tests") < list(named).index("infra tools install")


# --- macos-weekly.yml ----------------------------------------------------------------------


def test_macos_runs_weekly_and_by_hand_outside_ci() -> None:
    # A missing macOS runner must not block a merge, so no job of ci.yml runs on macOS.
    assert not any("macos" in str(job).lower() for job in load("ci.yml")["jobs"].values())
    weekly = load("macos-weekly.yml")
    assert weekly["on"] == {"schedule": [{"cron": "17 5 * * 1"}], "workflow_dispatch": None}
    assert set(weekly["jobs"]) == {"test-macos"}
    job = weekly["jobs"]["test-macos"]
    assert job["runs-on"] == "macos-26" and "if" not in job
    assert job["env"]["INFRA_UV_ARCHIVE"] == "uv-aarch64-apple-darwin.tar.gz"


def test_macos_runs_the_same_steps_as_ci() -> None:
    # Only the Windows step of ci.yml is left out, and only enable-cache of setup-uv differs
    # (this workflow saves no cache): any other change of one file needs the other.
    shared = [step for step in steps("ci.yml", "test") if "if" not in step]
    assert len(shared) == len(steps("ci.yml", "test")) - 1
    (setup_uv,) = [step for step in shared if step.get("uses", "").startswith("astral-sh/")]
    assert "enable-cache" not in setup_uv["with"]
    setup_uv["with"]["enable-cache"] = False
    assert steps("macos-weekly.yml", "test-macos") == shared
    assert load("macos-weekly.yml")["env"] == load("ci.yml")["env"]


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda path: path.name)
def test_the_scripts_parse_on_the_runner_python(script: Path) -> None:
    ast.parse(script.read_text(encoding="utf-8"), feature_version=(3, 12))


# --- release.yml and verify.yml ------------------------------------------------------------


def test_release_starts_only_on_a_module_tag() -> None:
    assert load("release.yml")["on"] == {"push": {"tags": ["aws/*/v*", "scaleway/*/v*"]}}
    publish = load("release.yml")["jobs"]["publish"]
    assert publish["if"] == "github.event_name == 'push' && github.ref_type == 'tag'"
    assert publish["env"]["GIT_TAG"] == "${{ github.ref_name }}"


@pytest.mark.parametrize("name", ["release.yml", "verify.yml"])
def test_the_contract_values_are_those_of_the_module_lock(name: str) -> None:
    job = "publish" if name == "release.yml" else "verify"
    env = load(name)["jobs"][job]["env"]
    assert {key: env[key] for key in CONTRACT} == CONTRACT
    assert by_name(name, job)["the tag"]["run"].startswith(
        'if ! [[ "$GIT_TAG" =~ $TAG_PATTERN ]]; then\n'
    )


@pytest.mark.parametrize(
    ("tag", "ok"),
    [
        ("aws/s3-bucket/v0.1.0", True),
        ("scaleway/object-bucket/v10.0.12", True),
        ("aws/s3-bucket/v01.0.0", False),
        ("aws/s3-bucket/v1.0.0-rc1", False),
        ("aws/x/v1.0.0", False),
        ("aws/S3/v1.0.0", False),
        ("gcp/s3-bucket/v1.0.0", False),
        ("aws/s3-bucket/sub/v1.0.0", False),
        ("aws/s3-bucket/v1.0.0\n", False),
    ],
)
def test_the_tag_pattern(tag: str, ok: bool) -> None:
    assert bool(re.fullmatch(TAG.strip("^$"), tag)) is ok


def test_release_and_verify_run_their_steps_in_this_order() -> None:
    assert [label(step) for step in steps("release.yml", "publish")] == RELEASE_STEPS
    assert [label(step) for step in steps("verify.yml", "verify")] == VERIFY_STEPS


def test_the_jobs_are_the_listed_ones_and_have_only_the_listed_keys() -> None:
    found = {
        (path.name, job): set(body)
        for path in WORKFLOWS.glob("*.yml")
        for job, body in load(path.name)["jobs"].items()
    }
    assert found.keys() == JOBS.keys()
    for key, keys in found.items():
        assert keys == JOBS[key], (key, "not in both", sorted(keys ^ JOBS[key]))


def test_no_step_has_a_condition_or_overrides_the_env_of_its_job() -> None:
    for name, job, step in all_steps():
        where = (name, job, label(step))
        allowed = STEP_KEYS | ({"if"} if where in STEP_IF else set())
        assert set(step) <= allowed, where
        assert set(step.get("env", {})) <= STEP_ENV[name], where
        token = step.get("env", {}).get("GH_TOKEN")
        assert token in (None, "${{ github.token }}"), where
    for where in STEP_IF:
        assert by_name(*where[:2])[where[2]]["if"] == "runner.os == 'Windows'"


@pytest.mark.parametrize(("name", "job"), sorted(RUN_SHA256))
def test_the_run_blocks_of_publish_and_verify_are_the_reviewed_ones(name: str, job: str) -> None:
    runs = "\0".join(step.get("run", "") for step in steps(name, job))
    assert hashlib.sha256(runs.encode()).hexdigest() == RUN_SHA256[name, job]


def test_no_release_before_the_date_and_oras_is_checked_before_it_is_unpacked() -> None:
    env, named = load("release.yml")["jobs"]["publish"]["env"], by_name("release.yml", "publish")
    assert env["NOT_BEFORE"] == "2026-12-23T12:45:00Z"
    assert "$NOT_BEFORE" in named["not before the date of ORAS"]["run"]
    assert env["ORAS_SHA256"] == "a3f9600ede822fa0eacc1160cb27243c1253f62cf2ddada7bebe203c551e6bb6"
    assert env["ORAS_SIGNER"] == "oras-project/oras/.github/workflows/release-github.yml"
    run = named["ORAS, checked by its sum and its attestation"]["run"]
    assert run.index("sha256sum -c") < run.index("gh attestation verify") < run.index("tar -x")
    assert '--signer-workflow "$ORAS_SIGNER"' in run


def test_the_commit_of_the_tag_is_the_commit_of_the_run_and_on_main() -> None:
    named = by_name("release.yml", "publish")
    assert named["actions/checkout"]["with"]["fetch-depth"] == 0
    run = named["the commit of the tag is on main and has the module"]["run"]
    assert 'git fetch --no-tags origin "+refs/heads/main:refs/remotes/origin/main"' in run
    assert '"$(git rev-parse --verify "refs/tags/$GIT_TAG^{commit}")" != "$GITHUB_SHA"' in run
    assert 'git merge-base --is-ancestor "$GITHUB_SHA" refs/remotes/origin/main' in run


def test_publish_uses_no_cache() -> None:
    named = by_name("release.yml", "publish")
    assert named["astral-sh/setup-uv"]["with"]["enable-cache"] is False
    assert "actions/cache" not in (WORKFLOWS / "release.yml").read_text(encoding="utf-8")


def test_the_checked_zip_is_the_pushed_zip() -> None:
    named = by_name("release.yml", "publish")
    assert load("release.yml")["jobs"]["publish"]["env"]["PACKAGE"] == "module.zip"
    zip_path = '"$RUNNER_TEMP/release/$PACKAGE"'
    package = named["the package is the tree of the commit"]["run"]
    assert f'git archive --format=zip --output={zip_path} "$GITHUB_SHA"' in package
    assert f'unzip -q {zip_path} -d "$RUNNER_TEMP/package-tree"' in package
    assert 'package_check.py "$RUNNER_TEMP/package-tree" "$GITHUB_SHA"' in package
    assert '--repo "$RUNNER_TEMP/package-tree" "$MODULE"' in named["modcheck on the package"]["run"]
    layout = named["the package as an OCI layout"]["run"]
    assert 'cd "$RUNNER_TEMP/release"' in layout and '"$PACKAGE:archive/zip"' in layout
    manifest = named["the manifest in the registry is the package"]["run"]
    assert f'"$RUNNER_TEMP/manifest.json" \\\n  {zip_path}' in manifest
    # Between the check and the push nothing else touches the zip or its directory.
    between = RELEASE_STEPS[RELEASE_STEPS.index("modcheck on the package") : -4]
    for name in between:
        run = named[name].get("run", "")
        if name != "the package as an OCI layout":
            assert "$RUNNER_TEMP/release" not in run and "$PACKAGE" not in run, name
    assert "module.zip" not in "".join(str(step) for step in named.values())


def test_an_existing_oci_tag_is_read_before_the_push() -> None:
    # The decision is release_check.py existing (test_release_check.py).
    run = by_name("release.yml", "publish")["an existing OCI tag keeps its digest"]["run"]
    assert run.startswith("code=0\n") and run.count("\n") == 5
    push = by_name("release.yml", "publish")["push the package"]["run"]
    assert push == '"$ORAS" cp --from-oci-layout "$RUNNER_TEMP/layout:$OCI_TAG" ' + (
        '"$OCI_REPOSITORY:$OCI_TAG"'
    )


def test_the_attestation_is_checked_with_the_contract_and_two_failing_probes() -> None:
    named = by_name("release.yml", "publish")
    attest = named["actions/attest"]
    assert attest["uses"] == "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6"
    assert attest["with"] == {
        "subject-name": "${{ env.OCI_REPOSITORY }}",
        "subject-digest": "${{ env.DIGEST }}",
        "push-to-registry": True,
    }
    run = named["the attestation passes the check of the module lock"]["run"]
    assert " ".join(run.replace("\\\n", " ").split()).count(VERIFY) == 1
    assert 'verify --source-digest "$GITHUB_SHA" --source-ref "refs/tags/$GIT_TAG"\n' in run
    assert "--source-ref refs/heads/main" in run and '"$GITHUB_SHA^{tree}"' in run
    env = load("release.yml")["jobs"]["publish"]["env"]
    assert env["REF_REFUSED"] == "Error: expected SourceRepositoryRef to be"
    assert env["DIGEST_REFUSED"] == "Error: expected SourceRepositoryDigest to be"
    assert load("release.yml")["concurrency"] == {
        "group": "release-${{ github.ref }}",
        "cancel-in-progress": False,
    }
    assert "for flag in --repo --signer-workflow --source-digest --source-ref" in run


@pytest.mark.parametrize("name", ["release.yml", "verify.yml"])
def test_the_summary_holds_only_names_digests_and_versions(name: str) -> None:
    job = "publish" if name == "release.yml" else "verify"
    run = by_name(name, job)["summary"]["run"]
    rows = re.findall(r'^    echo "\| ([^|]+) \|', run, re.MULTILINE)
    allowed = {"Release", "Verify", "---", "git_tag", "oci_tag", "commit", "digest", "gh"}
    allowed |= {"another source-ref", "another source-digest", "oras", "git", "tofu"}
    assert set(rows) <= allowed | {"tofu init without credentials", "on main"}
    assert "cat " not in run and "TOKEN" not in run and "config" not in run


def test_verify_reads_only_and_inits_without_credentials() -> None:
    verify = load("verify.yml")
    assert verify["on"]["workflow_dispatch"]["inputs"]["tag"]["required"] is True
    job = verify["jobs"]["verify"]
    assert job["env"]["GIT_TAG"] == "${{ inputs.tag }}"
    named = by_name("verify.yml", "verify")
    assert named["actions/checkout"]["with"]["fetch-depth"] == 0  # the history of main
    assert job["env"]["REF_REFUSED"] == "Error: expected SourceRepositoryRef to be"
    run = named["the attestation passes the check of the module lock"]["run"]
    assert " ".join(run.replace("\\\n", " ").split()).count(VERIFY) == 1
    assert 'if [ "$other_ref" = 0 ]; then' in run
    init = named["tofu init of the package, without credentials"]["run"]
    assert 'source = "oci://%s//%s?digest=%s"' in init
    assert 'env -i PATH="$PATH" HOME="$client/home"' in init
    assert "tofu init -backend=false" in init
