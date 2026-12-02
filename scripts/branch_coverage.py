"""Fail when branch coverage in a coverage.py JSON report is below a floor.

Usage: ``python scripts/branch_coverage.py coverage.json 90``
"""

import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any


def branch_percent(report: Mapping[str, Any]) -> float:
    """Return the percentage of branches covered; 100 when there are none."""
    totals = report["totals"]
    branches = int(totals.get("num_branches", 0))
    if branches == 0:
        return 100.0
    return 100.0 * int(totals["covered_branches"]) / branches


def check(report: Mapping[str, Any], floor: float) -> int:
    """Print the branch coverage and return 0 when it meets ``floor``, else 1."""
    percent = branch_percent(report)
    verdict = "ok" if percent >= floor else "too low"
    print(f"branch coverage {percent:.1f} %, floor {floor:g} %: {verdict}")
    return 0 if percent >= floor else 1


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 2:
        print("usage: branch_coverage.py COVERAGE_JSON FLOOR", file=sys.stderr)
        return 2
    report = json.loads(Path(args[0]).read_text(encoding="utf-8"))
    return check(report, float(args[1]))


if __name__ == "__main__":
    sys.exit(main())
