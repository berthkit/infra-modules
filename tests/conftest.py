"""Shared helpers: a fake runner for unit tests, the tool options for integration tests."""

import json
from collections.abc import Callable, Sequence
from pathlib import Path

import pytest

from modcheck.isolation import Result

TOOLS = {name: [name] for name in ("conftest", "tflint", "tofu")} | {"checkov": ["py", "-m", "ck"]}
TEST_FILE = {"run": {"plan": [{"command": "${plan}"}]}}


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption("--bin-dir", type=Path, help="tools from infra tools install")
    parser.addoption("--cache", type=Path, help="the cache of modcheck prepare")
    parser.addoption(
        "--require-tools", action="store_true", help="a skipped tools test fails the run (CI)"
    )


SKIPPED_TOOLS: list[str] = []  # the tools tests that skipped in this process


def pytest_runtest_logreport(report: pytest.TestReport) -> None:
    if report.skipped and "tools" in report.keywords:
        SKIPPED_TOOLS.append(report.nodeid)


def pytest_sessionfinish(session: pytest.Session) -> None:
    if session.config.getoption("--require-tools") and SKIPPED_TOOLS:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


def pytest_terminal_summary(
    terminalreporter: pytest.TerminalReporter, config: pytest.Config
) -> None:
    if config.getoption("--require-tools") and SKIPPED_TOOLS:
        count = len(SKIPPED_TOOLS)
        terminalreporter.write_line(
            f"ERROR --require-tools: {count} tools test{'s' * (count != 1)} skipped: "
            + ", ".join(SKIPPED_TOOLS),
            red=True,
        )


@pytest.fixture
def tool_dirs(request: pytest.FixtureRequest) -> tuple[Path, Path]:
    if request.node.get_closest_marker("tools") is None:
        pytest.fail(f"{request.node.nodeid} uses tool_dirs without @pytest.mark.tools")
    bin_dir, cache = (request.config.getoption(name) for name in ("--bin-dir", "--cache"))
    if bin_dir is None or cache is None:
        pytest.skip("needs --bin-dir and --cache (see README.md)")
    return bin_dir, cache


def write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return root


def answer(
    bodies: dict[str, object] | None = None, show: dict[str, object] | None = None
) -> Callable[[list[str], Path], Result]:
    """Answers in the shape of the real tools; parse gives bodies[file] (default: valid)."""

    def reply(argv: list[str], cwd: Path) -> Result:
        if "parse" in argv:
            files = argv[argv.index("hcl2") + 1 :]
            out = {f: (bodies or {}).get(f, TEST_FILE if "/" in f else {}) for f in files}
            return Result(0, json.dumps(out[files[0]] if len(files) == 1 else out), "")
        if "show" in argv:
            return Result(0, json.dumps(show or {}), "")
        if "test" in argv:
            line = {"type": "test_run", "test_run": {"path": "t", "run": "plan", "status": "pass"}}
            return Result(0, json.dumps(line), "")
        if "-d" in argv:
            return Result(
                0, json.dumps({"failed": 0, "parsing_errors": 0, "resource_count": 0}), ""
            )
        if "verify" in argv:
            return Result(0, "1 test, 1 passed, 0 warnings, 0 failures, 0 exceptions\n", "")
        return Result(0, "Conftest: 0.71.1\nOPA: 1.21.1\n", "")

    return reply


class FakeRunner:
    """Records every call instead of starting a process."""

    def __init__(self, reply: Callable[[list[str], Path], Result] | None = None) -> None:
        self.calls: list[tuple[list[str], Path]] = []
        self.listings: list[list[str]] = []  # the files in cwd at each call
        self.reply = reply or answer()

    def run(self, argv: Sequence[str], cwd: Path, timeout: float) -> Result:
        assert timeout > 0
        self.calls.append((list(argv), cwd))
        self.listings.append(sorted(path.name for path in cwd.iterdir()))
        return self.reply(list(argv), cwd)

    def tools(self) -> list[str]:
        """The tool and its first argument of each call, e.g. 'tofu show'."""
        return [" ".join(argv[:2]) if argv[0] != "py" else "checkov" for argv, _ in self.calls]
