"""ci-ok: the one required check of the ci workflow (the ruleset of main requires it).

Reads the result of every job ci-ok needs and fails unless each expected job succeeded.
Everything else fails: a failed, cancelled or skipped job (a skipped check would count as
passed), a missing job, a job ci.yml does not have, an unknown result. Standard library
only: it runs on the system python3 of the runner (3.12).
"""

import json
import os
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass

EXPECTED_JOBS = ("lint", "test")
_UNSAFE = re.compile(r"[^a-z0-9_-]")


class CiOkError(Exception):
    """The gate cannot decide; ci-ok fails."""


@dataclass(frozen=True)
class Verdict:
    job: str
    result: str
    ok: bool
    reason: str


def _result(entry: object) -> str | None:
    result = entry.get("result") if isinstance(entry, Mapping) else None
    return result if isinstance(result, str) else None


def decide(needs: Mapping[str, object]) -> list[Verdict]:
    """One verdict per job in needs, plus one per expected job that is missing."""
    verdicts = []
    for job in sorted(needs):
        result = _result(needs[job])
        if job not in EXPECTED_JOBS:
            verdicts.append(Verdict(job, result or "unknown", False, "not a job of ci.yml"))
        elif result is None:
            verdicts.append(Verdict(job, "unknown", False, "no known result"))
        else:
            ok = result == "success"
            verdicts.append(Verdict(job, result, ok, "passed" if ok else "required"))
    for job in EXPECTED_JOBS:
        if job not in needs:
            verdicts.append(Verdict(job, "absent", False, "missing from needs"))
    return verdicts


def _safe(text: str) -> str:
    return _UNSAFE.sub("?", text)


def main(env: Mapping[str, str] = os.environ) -> int:
    try:
        needs = json.loads(env.get("NEEDS", ""))
    except ValueError:
        needs = None
    if not isinstance(needs, dict) or not needs:
        message = "NEEDS is not a non-empty JSON object"
        print(f"FAIL ci-ok: {message}")
        print(f"::error title=ci-ok::{message}")
        return 1
    verdicts = decide(needs)
    for verdict in verdicts:
        job, result = _safe(verdict.job), _safe(verdict.result)
        if verdict.ok:
            print(f"ok   {job} {result}")
        else:
            print(f"FAIL {job} {result}: {verdict.reason}")
            print(f"::error title=ci-ok::{job} {result}: {verdict.reason}")
    return 0 if all(verdict.ok for verdict in verdicts) else 1


if __name__ == "__main__":
    sys.exit(main())
