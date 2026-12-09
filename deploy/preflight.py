#!/usr/bin/env python
"""Thin deploy-time preflight wrapper around honeypot.preflight."""

from __future__ import annotations

import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parents[1] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from honeypot.preflight import run_preflight  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    result = run_preflight([8080, 2222])
    for check in result.checks:
        state = "ok" if check.ok else "FAIL"
        print(f"preflight {check.name}: {state} - {check.detail}")
    for confirmation in result.confirmations:
        print(f"preflight confirmation required: {confirmation}")
    if result.requires_confirmation:
        return 3
    if not result.ok:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
