from __future__ import annotations

from collections.abc import Iterable
from typing import cast

import pytest

from mcp_hitl_guard import (
    AccessPolicy,
    AllOfPolicy,
    AnyOfPolicy,
    ScopeContext,
    StaticRolePolicy,
    UnauthorizedActionError,
    enforce_active_workspace,
)

CONTEXT = ScopeContext("user", "workspace", roles=frozenset({"buyer"}))


class FixedPolicy:
    def __init__(self, result: bool) -> None:
        self.result = result
        self.calls: list[tuple[ScopeContext, str]] = []

    def is_allowed(self, context: ScopeContext, permission: str) -> bool:
        self.calls.append((context, permission))
        return self.result


class RaisingPolicy:
    def __init__(self) -> None:
        self.calls = 0

    def is_allowed(self, context: ScopeContext, permission: str) -> bool:
        self.calls += 1
        raise RuntimeError("policy backend unavailable")


@pytest.mark.parametrize(
    ("first", "second", "expected"),
    [(True, True, True), (True, False, False), (False, True, False), (False, False, False)],
)
def test_all_of_requires_every_child(first: bool, second: bool, expected: bool) -> None:
    policy: AccessPolicy = AllOfPolicy([FixedPolicy(first), FixedPolicy(second)])
    assert policy.is_allowed(CONTEXT, "approve") is expected


@pytest.mark.parametrize(
    ("first", "second", "expected"),
    [(True, True, True), (True, False, True), (False, True, True), (False, False, False)],
)
def test_any_of_requires_one_child(first: bool, second: bool, expected: bool) -> None:
    policy: AccessPolicy = AnyOfPolicy([FixedPolicy(first), FixedPolicy(second)])
    assert policy.is_allowed(CONTEXT, "approve") is expected


@pytest.mark.parametrize("composite", [AllOfPolicy, AnyOfPolicy])
def test_single_child_decision_is_passed_through(
    composite: type[AllOfPolicy] | type[AnyOfPolicy],
) -> None:
    child = FixedPolicy(True)
    assert composite([child]).is_allowed(CONTEXT, "approve") is True
    assert child.calls == [(CONTEXT, "approve")]
    assert composite([FixedPolicy(False)]).is_allowed(CONTEXT, "approve") is False


def test_all_of_short_circuits_on_first_denial() -> None:
    first, second, third = FixedPolicy(True), FixedPolicy(False), FixedPolicy(True)
    assert AllOfPolicy([first, second, third]).is_allowed(CONTEXT, "approve") is False
    assert first.calls == [(CONTEXT, "approve")]
    assert second.calls == [(CONTEXT, "approve")]
    assert third.calls == []


def test_any_of_short_circuits_on_first_grant() -> None:
    first, second, third = FixedPolicy(False), FixedPolicy(True), FixedPolicy(False)
    assert AnyOfPolicy([first, second, third]).is_allowed(CONTEXT, "approve") is True
    assert first.calls == [(CONTEXT, "approve")]
    assert second.calls == [(CONTEXT, "approve")]
    assert third.calls == []


@pytest.mark.parametrize("composite", [AllOfPolicy, AnyOfPolicy])
@pytest.mark.parametrize("empty", [[], (), iter(())], ids=["list", "tuple", "iterator"])
def test_rejects_empty_children(
    composite: type[AllOfPolicy] | type[AnyOfPolicy], empty: Iterable[AccessPolicy]
) -> None:
    with pytest.raises(ValueError, match="At least one sub-policy"):
        composite(empty)


def test_all_of_denies_when_a_child_raises() -> None:
    raising, after = RaisingPolicy(), FixedPolicy(True)
    policy = AllOfPolicy([FixedPolicy(True), raising, after])
    assert policy.is_allowed(CONTEXT, "approve") is False
    assert raising.calls == 1
    assert after.calls == []


def test_any_of_treats_raising_child_as_denial_and_continues() -> None:
    raising, after = RaisingPolicy(), FixedPolicy(True)
    assert AnyOfPolicy([raising, after]).is_allowed(CONTEXT, "approve") is True
    assert raising.calls == 1
    assert after.calls == [(CONTEXT, "approve")]


def test_any_of_denies_when_every_child_raises() -> None:
    assert AnyOfPolicy([RaisingPolicy(), RaisingPolicy()]).is_allowed(CONTEXT, "x") is False


@pytest.mark.parametrize("composite", [AllOfPolicy, AnyOfPolicy])
@pytest.mark.parametrize("result", [1, "yes", None, object()])
def test_non_bool_child_results_deny(
    composite: type[AllOfPolicy] | type[AnyOfPolicy], result: object
) -> None:
    assert composite([FixedPolicy(cast(bool, result))]).is_allowed(CONTEXT, "approve") is False


@pytest.mark.parametrize("composite", [AllOfPolicy, AnyOfPolicy])
def test_children_are_captured_at_construction(
    composite: type[AllOfPolicy] | type[AnyOfPolicy],
) -> None:
    children: list[AccessPolicy] = [FixedPolicy(False)]
    policy = composite(children)
    children.clear()
    children.append(FixedPolicy(True))
    assert policy.is_allowed(CONTEXT, "approve") is False


def test_iterator_children_are_reusable_across_decisions() -> None:
    policy = AllOfPolicy(child for child in [FixedPolicy(True), FixedPolicy(True)])
    assert policy.is_allowed(CONTEXT, "approve") is True
    assert policy.is_allowed(CONTEXT, "approve") is True


def test_composites_nest_and_guard_enforce_active_workspace() -> None:
    roles = StaticRolePolicy({"buyer": {"orders:create", "orders:read"}})
    policy = AllOfPolicy([roles, AnyOfPolicy([FixedPolicy(False), FixedPolicy(True)])])
    assert enforce_active_workspace(CONTEXT, required_permission="orders:create", policy=policy)

    denied = AllOfPolicy([roles, AnyOfPolicy([RaisingPolicy(), FixedPolicy(False)])])
    with pytest.raises(UnauthorizedActionError):
        enforce_active_workspace(CONTEXT, required_permission="orders:create", policy=denied)
