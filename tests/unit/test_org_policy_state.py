"""Enforcement of a constraint from the collected policies (checks/org_policy_state.py)."""

from __future__ import annotations

import pytest

from gcp_abuse_scanner.checks.org_policy_state import constraint_state, policy_enforced
from gcp_abuse_scanner.models.inventory import OrgPolicy, ResourceInventory


@pytest.mark.parametrize(
    ("rules", "enforced"),
    [
        ([{"enforce": True}], True),
        ([{"enforce": "TRUE"}], True),
        ([{"enforce": False}], False),
        ([{"allowAll": True}], False),
        ([{"denyAll": True}], True),
        ([{"values": {"allowedValues": ["C0abc"]}}], True),
        ([{"values": {"deniedValues": ["in:eu-locations"]}}], True),
        ([{"values": {"allowedValues": []}}], False),
        # Conditional rules apply to tagged resources only.
        ([{"enforce": True, "condition": {"expression": "resource.matchTag('a/b', 'c')"}}], False),
        ([{"enforce": True, "condition": {"expression": "x"}}, {"enforce": True}], True),
        ([], False),
    ],
)
def test_policy_enforced(rules: list[dict], enforced: bool) -> None:
    assert policy_enforced({"spec": {"rules": rules}}) is enforced


def test_policy_without_spec_enforces_nothing() -> None:
    assert policy_enforced({}) is False
    assert policy_enforced({"name": "x"}) is False


def _policy(resource: str, constraint: str, enforce: bool, effective: bool) -> OrgPolicy:
    return OrgPolicy(
        resource=resource,
        constraint=constraint,
        policy={"spec": {"rules": [{"enforce": enforce}]}},
        effective=effective,
    )


def test_projects_decide_over_the_organization() -> None:
    c = "constraints/x"
    inventory = ResourceInventory(
        org_policies=[
            _policy("organizations/1", c, False, effective=False),
            _policy("projects/a", c, True, effective=True),
        ]
    )
    state = constraint_state(inventory, c)
    assert (state.source, state.enforced, state.not_enforced_projects) == ("projects", True, [])


def test_any_variant_enforces_a_project() -> None:
    inventory = ResourceInventory(
        org_policies=[
            _policy("projects/a", "constraints/classic", False, effective=True),
            _policy("projects/a", "constraints/managed", True, effective=True),
            _policy("projects/b", "constraints/classic", False, effective=True),
        ]
    )
    state = constraint_state(inventory, "constraints/classic", "constraints/managed")
    assert state.enforced is False and state.not_enforced_projects == ["b"]


def test_unknown_without_policies() -> None:
    state = constraint_state(ResourceInventory(), "constraints/x")
    assert (state.source, state.enforced) == ("unknown", None)
