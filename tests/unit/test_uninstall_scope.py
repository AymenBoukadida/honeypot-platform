"""Unit tests for the scoped teardown planner (no Docker required)."""

from __future__ import annotations

import pytest

from honeypot.ops.uninstall import ConfirmationRequired, compose_down_plan


def test_default_plan_only_removes_the_project_containers() -> None:
    plan = compose_down_plan("honeypot")
    assert plan == [
        ["docker", "compose", "-p", "honeypot", "down", "--remove-orphans"]
    ]


def test_purge_requires_confirmation() -> None:
    with pytest.raises(ConfirmationRequired) as raised:
        compose_down_plan("honeypot", purge_data=True)
    assert "--yes" in str(raised.value)


def test_confirmed_purge_removes_only_the_project_volume() -> None:
    plan = compose_down_plan("honeypot", purge_data=True, confirmed=True)
    assert plan[-1] == ["docker", "volume", "rm", "honeypot_hp-data"]
    assert len(plan) == 2


def test_plan_never_contains_global_prune_or_force_remove() -> None:
    for purge in (False, True):
        plan = compose_down_plan("hp", purge_data=purge, confirmed=True)
        flattened = " ".join(" ".join(command) for command in plan)
        assert "prune" not in flattened
        assert " rm -f" not in flattened
        assert "system" not in flattened


def test_invalid_project_name_is_rejected() -> None:
    for name in ("", "../escape", "a b", "x;rm"):
        with pytest.raises(ValueError):
            compose_down_plan(name)
