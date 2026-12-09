from __future__ import annotations

import argparse
from collections.abc import Callable
from dataclasses import dataclass

from honeypot import __version__
from honeypot.preflight import DEFAULT_REQUESTED_PORTS, run_preflight

Handler = Callable[[argparse.Namespace], int]


@dataclass(frozen=True, slots=True)
class Command:
    name: str
    help: str
    handler: Handler


COMMANDS: dict[str, Command] = {}


def command(name: str, help: str) -> Callable[[Handler], Handler]:
    def register(handler: Handler) -> Handler:
        if name in COMMANDS:
            raise ValueError(f"duplicate command: {name}")
        COMMANDS[name] = Command(name=name, help=help, handler=handler)
        return handler

    return register


@command("version", "Print the application version")
def _version(_args: argparse.Namespace) -> int:
    print(__version__)
    return 0


@command("preflight", "Run deployment preflight checks")
def _preflight(args: argparse.Namespace) -> int:
    ports = [int(port) for port in (args.ports or DEFAULT_REQUESTED_PORTS)]
    if args.dry_run:
        print("preflight: dry run, no changes will be made")
    result = run_preflight(ports)
    for check in result.checks:
        state = "ok" if check.ok else "FAIL"
        print(f"preflight {check.name}: {state} - {check.detail}")
    for confirmation in result.confirmations:
        print(f"preflight confirmation required: {confirmation}")
    if result.requires_confirmation:
        if args.non_interactive:
            print("preflight: cannot confirm interactively; resolve or confirm manually")
        return 3
    if not result.ok:
        return 2
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="honeypot")
    subparsers = parser.add_subparsers(dest="command", required=True)
    for cmd in COMMANDS.values():
        subparser = subparsers.add_parser(cmd.name, help=cmd.help)
        if cmd.name == "preflight":
            subparser.add_argument(
                "--dry-run",
                action="store_true",
                help="print the preflight plan without starting services",
            )
            subparser.add_argument(
                "--non-interactive",
                action="store_true",
                help="never prompt for confirmation; fail when one is required",
            )
            subparser.add_argument(
                "--ports",
                nargs="+",
                type=int,
                default=None,
                help=(
                    "decoy ports to check (default: "
                    + " ".join(str(port) for port in DEFAULT_REQUESTED_PORTS)
                    + ")"
                ),
            )
        subparser.set_defaults(handler=cmd.handler)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
