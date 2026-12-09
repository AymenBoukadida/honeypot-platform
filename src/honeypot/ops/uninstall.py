"""Scoped teardown planner.

The planner only ever emits commands that target one Compose project. It
cannot produce a global prune or remove an arbitrary container.
"""

from __future__ import annotations

import argparse
import re
import shlex

PROJECT_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")
VOLUME_SUFFIX = "_hp-data"
CONFIRMATION_PHRASE = (
    "refusing to delete the data volume without --yes; "
    "run again with --purge-data --yes to delete it"
)


class ConfirmationRequired(RuntimeError):
    """Raised when a destructive action was requested without confirmation."""


def compose_down_plan(
    project: str,
    *,
    purge_data: bool = False,
    confirmed: bool = False,
) -> list[list[str]]:
    """Return the exact teardown commands for *project*.

    Raises ConfirmationRequired when the data volume would be deleted without
    an explicit confirmation, and ValueError for an unsafe project name.
    """
    if not PROJECT_PATTERN.fullmatch(project):
        raise ValueError(f"invalid compose project name: {project!r}")

    plan: list[list[str]] = [
        ["docker", "compose", "-p", project, "down", "--remove-orphans"]
    ]
    if purge_data:
        if not confirmed:
            raise ConfirmationRequired(CONFIRMATION_PHRASE)
        volume = f"{project}{VOLUME_SUFFIX}"
        if not volume.startswith(f"{project}_"):
            raise ValueError(f"refusing to remove volume outside project: {volume}")
        plan.append(["docker", "volume", "rm", volume])
    return plan


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="honeypot-uninstall")
    parser.add_argument("--project", default="honeypot")
    parser.add_argument("--purge-data", action="store_true")
    parser.add_argument("--yes", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    try:
        plan = compose_down_plan(
            args.project, purge_data=args.purge_data, confirmed=args.yes
        )
    except ConfirmationRequired as error:
        print(f"uninstall: {error}", flush=True)
        return 2
    except ValueError as error:
        print(f"uninstall: {error}", flush=True)
        return 2

    for command in plan:
        print(" ".join(shlex.quote(part) for part in command))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
