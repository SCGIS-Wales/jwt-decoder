"""Add the install instructions for a release to its notes.

Fills in a ``string.Template`` with the release's ``$version``, ``$tag`` and ``$repository``
and places it between ``<!-- install:start -->`` and ``<!-- install:end -->``: in place of
the copy an earlier run added, or after the notes and a blank line. Running it again therefore
never adds a second copy. The new notes go to standard output.

Usage: ``python3 -I scripts/release_notes.py TEMPLATE VERSION TAG REPOSITORY NOTES_FILE``
"""

import string
import sys
from collections.abc import Sequence
from pathlib import Path

START = "<!-- install:start -->"
END = "<!-- install:end -->"
USAGE = "usage: release_notes.py TEMPLATE VERSION TAG REPOSITORY NOTES_FILE"


def render(template: str, version: str, tag: str, repository: str) -> str:
    """Fill in ``template``; an unknown placeholder raises ``KeyError``."""
    return string.Template(template).substitute(version=version, tag=tag, repository=repository)


def with_section(notes: str, section: str) -> str:
    """Return ``notes`` holding ``section`` once, between the markers.

    Markers that are missing their partner, out of order or repeated raise ``ValueError``.
    """
    block = f"{START}\n{section.strip()}\n{END}"
    starts, ends = notes.count(START), notes.count(END)
    if starts == ends == 0:
        head = notes.rstrip()
        return f"{head}\n\n{block}\n" if head else f"{block}\n"
    before, _, rest = notes.partition(START)
    if starts != 1 or ends != 1 or END not in rest:
        raise ValueError(f"the notes must hold {START} once, followed by {END} once")
    _, _, after = rest.partition(END)
    return f"{before}{block}{after}".rstrip() + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 5 or not all(args):
        print(USAGE, file=sys.stderr)
        return 2
    template, version, tag, repository, notes = args
    section = render(Path(template).read_text(encoding="utf-8"), version, tag, repository)
    sys.stdout.write(with_section(Path(notes).read_text(encoding="utf-8"), section))
    return 0


if __name__ == "__main__":
    sys.exit(main())
