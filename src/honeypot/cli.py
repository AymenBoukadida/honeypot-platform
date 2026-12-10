from __future__ import annotations

import argparse
import json
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy.orm import Session as OrmSession

from honeypot import __version__
from honeypot.artifacts import ArtifactStore
from honeypot.canary.lifecycle import TokenService
from honeypot.db import build_engine
from honeypot.export import export_evidence
from honeypot.ops.backup import create_backup
from honeypot.ops.restore import restore_backup
from honeypot.preflight import DEFAULT_REQUESTED_PORTS, run_preflight
from honeypot.retention import RetentionService
from honeypot.settings import Settings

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


@command("backup", "Create a verified backup archive")
def _backup(args: argparse.Namespace) -> int:
    path = create_backup(args.destination, data_dir=args.data_dir)
    print(json.dumps({"archive": str(path), "bytes": path.stat().st_size}))
    return 0


@command("restore", "Restore a verified backup archive")
def _restore(args: argparse.Namespace) -> int:
    report = restore_backup(
        args.archive,
        args.destination,
        run_migrations=not args.skip_migrations,
    )
    payload = asdict(report)
    payload["database_path"] = str(report.database_path)
    print(json.dumps(payload))
    return 0


@command("retention", "Prune aged telemetry and enforce storage quotas")
def _retention(_args: argparse.Namespace) -> int:
    settings = Settings.from_env()
    engine = build_engine(settings)
    try:
        with OrmSession(engine) as session:
            report = RetentionService(
                session, ArtifactStore(settings.data_dir), settings
            ).prune(datetime.now(UTC).replace(tzinfo=None))
            session.commit()
    finally:
        engine.dispose()
    print(json.dumps(asdict(report)))
    return 0


@command("export", "Write an evidence bundle")
def _export(args: argparse.Namespace) -> int:
    settings = Settings.from_env()
    filters: dict[str, object] = {}
    for name in ("since", "until", "source_ip", "session_id", "service_instance_id", "token_id"):
        value = getattr(args, name)
        if value is None:
            continue
        if name in {"since", "until"}:
            filters[name] = _parse_timestamp(value)
        else:
            filters[name] = value
    engine = build_engine(settings)
    try:
        with OrmSession(engine) as session:
            manifest = export_evidence(
                session,
                args.destination,
                filters,
                data_dir=settings.data_dir,
                store=ArtifactStore(settings.data_dir),
            )
    finally:
        engine.dispose()
    payload = asdict(manifest)
    payload["directory"] = str(manifest.directory)
    payload["filters"] = {
        key: value.isoformat() if isinstance(value, datetime) else value
        for key, value in manifest.filters.items()
    }
    print(json.dumps(payload))
    return 0


@command("republish", "Rebuild decoy-rendered artifacts from stored tokens")
def _republish(_args: argparse.Namespace) -> int:
    settings = Settings.from_env()
    engine = build_engine(settings)
    try:
        with OrmSession(engine) as session:
            published = TokenService(
                session,
                ArtifactStore(settings.data_dir),
                rendered_dir=settings.rendered_dir,
            ).republish_all()
            session.commit()
    finally:
        engine.dispose()
    print(json.dumps({"published": published}))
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


def _parse_timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(UTC).replace(tzinfo=None)
    return parsed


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
        if cmd.name == "backup":
            subparser.add_argument("destination", type=Path)
            subparser.add_argument(
                "--data-dir",
                type=Path,
                default=None,
                help="data directory to back up (default: HP_DATA_DIR)",
            )
        if cmd.name == "restore":
            subparser.add_argument("archive", type=Path)
            subparser.add_argument("destination", type=Path)
            subparser.add_argument(
                "--skip-migrations",
                action="store_true",
                help="restore the database exactly as archived",
            )
        if cmd.name == "export":
            subparser.add_argument("destination", type=Path)
            subparser.add_argument("--since", default=None)
            subparser.add_argument("--until", default=None)
            subparser.add_argument("--source-ip", dest="source_ip", default=None)
            subparser.add_argument("--session-id", dest="session_id", default=None)
            subparser.add_argument(
                "--service-instance-id", dest="service_instance_id", default=None
            )
            subparser.add_argument("--token-id", dest="token_id", default=None)
        subparser.set_defaults(handler=cmd.handler)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
