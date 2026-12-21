"""--require-tools: a skipped tools test fails the run, so CI cannot pass without the tools."""

from pathlib import Path

import pytest

CONFTEST = Path(__file__).with_name("conftest.py")
TESTS = """
import pytest

@pytest.mark.tools
def test_with_tools(tool_dirs):
    assert tool_dirs

def test_unit():
    pytest.skip("a unit test may skip")
"""


def _run(pytester: pytest.Pytester, *args: str) -> pytest.RunResult:
    pytester.makeconftest(CONFTEST.read_text(encoding="utf-8"))
    pytester.makeini("[pytest]\nmarkers = tools: needs the tools\n")
    pytester.makepyfile(test_some=TESTS)
    return pytester.runpytest_subprocess("-p", "no:cacheprovider", *args)


def test_without_the_option_a_skipped_tools_test_passes(pytester: pytest.Pytester) -> None:
    result = _run(pytester)
    assert result.ret == 0
    result.assert_outcomes(skipped=2)


def test_with_the_option_a_skipped_tools_test_fails(pytester: pytest.Pytester) -> None:
    result = _run(pytester, "--require-tools")
    assert result.ret == pytest.ExitCode.TESTS_FAILED
    result.stdout.fnmatch_lines(["*--require-tools: 1 tools test skipped: *test_with_tools*"])


def test_with_the_option_and_the_tools_it_passes(pytester: pytest.Pytester, tmp_path: Path) -> None:
    result = _run(pytester, "--require-tools", f"--bin-dir={tmp_path}", f"--cache={tmp_path}")
    assert result.ret == 0
    result.assert_outcomes(passed=1, skipped=1)


def test_a_test_with_the_tools_but_without_the_mark_fails(pytester: pytest.Pytester) -> None:
    # -m tools in CI would never select it, so it would run nowhere.
    pytester.makeconftest(CONFTEST.read_text(encoding="utf-8"))
    pytester.makepyfile(test_some="def test_x(tool_dirs):\n    pass\n")
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider")
    result.assert_outcomes(errors=1)
    result.stdout.fnmatch_lines(["*uses tool_dirs without @pytest.mark.tools*"])
