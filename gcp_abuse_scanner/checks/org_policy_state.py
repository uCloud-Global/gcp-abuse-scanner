"""Whether an Organization Policy constraint is enforced, from the collected policies.

Two kinds of entries reach the checks (see ``collectors/org_policy.py``):

* **set on a node** (``OrgPolicy.effective = False``): what the organization itself sets
  (``get``; ``{}`` when it sets nothing);
* **effective on a project** (``effective = True``): the policy in force on the project,
  inherited from its folders and organization (``getEffectivePolicy``).

The state of a constraint is read from the projects' effective policies when the scan has
them (enforced only if enforced on **every** project whose policy was read), else from the
organization's own policy. Without either it is unknown: a policy that was not read is never
reported as "not enforced".

"Enforced" is about the rules, not about a policy existing: ``enforce: false`` or
``allowAll`` is a configured policy that enforces nothing.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from gcp_abuse_scanner.models.inventory import ResourceInventory

__all__ = ["ConstraintState", "constraint_state", "policy_enforced"]


def _is_true(value: object) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).upper() == "TRUE"


def policy_enforced(policy: dict[str, Any]) -> bool:
    """True when the policy has an unconditional rule that restricts something.

    Boolean constraints: ``enforce: true``. List constraints: ``denyAll`` or a non-empty
    ``allowedValues`` / ``deniedValues``; ``allowAll`` restricts nothing. A rule with a
    ``condition`` applies to tagged resources only, so it does not make the constraint
    enforced for the node as a whole.
    """
    spec = policy.get("spec") or {}
    for rule in spec.get("rules") or []:
        if not isinstance(rule, dict) or rule.get("condition"):
            continue
        if _is_true(rule.get("enforce", False)) or _is_true(rule.get("denyAll", False)):
            return True
        values = rule.get("values")
        if isinstance(values, dict) and (values.get("allowedValues") or values.get("deniedValues")):
            return True
    return False


@dataclass(frozen=True)
class ConstraintState:
    source: Literal["projects", "organization", "unknown"]
    enforced: bool | None
    """None when unknown."""
    not_enforced_projects: list[str] = field(default_factory=list)
    """Projects where none of the constraints is in force (``source = projects``)."""


def constraint_state(inventory: ResourceInventory, *constraints: str) -> ConstraintState:
    """State of a control that any of ``constraints`` satisfies (e.g. the classic and the
    managed variant of the same constraint)."""
    wanted = set(constraints)
    per_project: dict[str, bool] = {}
    org: list[bool] = []
    for policy in inventory.org_policies:
        if policy.constraint not in wanted:
            continue
        enforced = policy_enforced(policy.policy)
        if policy.effective and policy.resource.startswith("projects/"):
            project = policy.resource.split("/", 1)[1]
            per_project[project] = per_project.get(project, False) or enforced
        elif not policy.effective and policy.resource.startswith("organizations/"):
            org.append(enforced)
    if per_project:
        missing = sorted(p for p, ok in per_project.items() if not ok)
        return ConstraintState("projects", not missing, missing)
    if org:
        return ConstraintState("organization", any(org))
    return ConstraintState("unknown", None)
