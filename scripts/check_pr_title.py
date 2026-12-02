"""Check that a pull request title follows Conventional Commits.

release-please reads the squash merge titles on ``main`` to choose the next version
and to write the changelog, so every title must parse. The title is read from the
``PR_TITLE`` environment variable and never interpolated into a shell command.
"""

import os
import re
import sys
from collections.abc import Sequence

TYPES = (
    "build",
    "chore",
    "ci",
    "docs",
    "feat",
    "fix",
    "perf",
    "refactor",
    "revert",
    "style",
    "test",
)
_PATTERN = re.compile(
    r"^(?P<type>[A-Za-z]+)(?:\((?P<scope>[a-z0-9][a-z0-9-]*)\))?(?P<breaking>!)?:(?P<rest>.*)$"
)
EXAMPLE = "'type(scope): subject', for example 'fix: refuse weak RSA keys'"


def title_problem(title: str) -> str | None:
    """Return why ``title`` is not a Conventional Commits title, or None when it is."""
    match = _PATTERN.match(title.strip())
    if match is None:
        return f"title must look like {EXAMPLE}"
    if match["type"] not in TYPES:
        return f"type {match['type']!r} is not one of {', '.join(TYPES)}"
    rest = match["rest"]
    subject = rest.strip()
    if not subject:
        return "subject is empty"
    if not rest.startswith(" "):
        return "a space must follow the colon"
    if subject.endswith("."):
        return "subject should not end with a full stop"
    return None


def main(argv: Sequence[str] | None = None) -> int:
    del argv
    problem = title_problem(os.environ.get("PR_TITLE", ""))
    if problem is not None:
        print(f"Pull request title: {problem}", file=sys.stderr)
        return 1
    print("Pull request title follows Conventional Commits")
    return 0


if __name__ == "__main__":
    sys.exit(main())
