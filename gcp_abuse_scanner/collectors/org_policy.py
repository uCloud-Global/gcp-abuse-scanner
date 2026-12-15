"""Org Policy collector — reads Organization Policy constraints.

* **Organization:** the policies set on the organization itself (``get``), for every
  relevant constraint. ``{}`` records "not set there" (the org-level checks CMN-005 and
  GEM-050 read these).
* **Projects:** the policy in force (``getEffectivePolicy``) of the constraints the checks
  evaluate per project (CM-002, CM-011), for **every** project of the scan. The effective
  policy includes what a project inherits from its folders and organization: a project
  without its own policy under an enforcing organization is enforced. Until 0.1.6 only the
  first 20 projects were read, with ``get``, so a project that inherited an enforced policy
  was reported as not enforced.

Project reads run in a small thread pool (one client per thread) and retry 429/5xx with
backoff. A project whose policy cannot be read records a coverage gap and no entry: an
unreadable policy is never an absent one.
"""

from __future__ import annotations

import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING, Any

from gcp_abuse_scanner.collectors.base import BaseCollector, _fmt_exc
from gcp_abuse_scanner.models.inventory import OrgPolicy, ResourceInventory

if TYPE_CHECKING:
    pass

logger = logging.getLogger(__name__)

# Key constraints relevant to crypto mining and Gemini abuse prevention
_RELEVANT_CONSTRAINTS = [
    "constraints/compute.vmExternalIpAccess",
    "constraints/compute.requireShieldedVm",
    "constraints/compute.restrictCloudRunRegion",
    "constraints/gcp.resourceLocations",
    "constraints/iam.disableServiceAccountKeyCreation",
    "constraints/iam.disableServiceAccountKeyUpload",
    "constraints/iam.allowedPolicyMemberDomains",
    "constraints/compute.restrictXpnProjectLienRemoval",
    "constraints/compute.skipDefaultNetworkCreation",
    "constraints/run.allowedIngress",
    "constraints/run.allowedVPCEgress",
    "constraints/aiplatform.allowedModels",
    "constraints/compute.restrictProtocolForwardingCreationForTypes",
    "constraints/iam.managed.disableServiceAccountKeyCreation",
]


MANAGED_SA_KEY_CREATION = "constraints/iam.managed.disableServiceAccountKeyCreation"
"""Managed variant of ``iam.disableServiceAccountKeyCreation``; enforced by default in
organizations created since 2024 ("secure by default")."""

PROJECT_CONSTRAINTS: tuple[str, ...] = (
    "constraints/compute.vmExternalIpAccess",
    "constraints/gcp.resourceLocations",
    "constraints/iam.disableServiceAccountKeyCreation",
    MANAGED_SA_KEY_CREATION,
    "constraints/compute.skipDefaultNetworkCreation",
    "constraints/iam.allowedPolicyMemberDomains",
)
"""Constraints whose effective policy is read for every project of the scan: CM-002 and
CM-011 evaluate them per project; GEM-050 and CMN-005 use them when the organization's own
policies are not read (folder or project scans) and to see what projects actually inherit."""

MAX_WORKERS = 8
"""Concurrent project reads (each with its own client)."""

RETRIES = 3
"""``execute(num_retries=...)``: googleapiclient retries 429 and 5xx with backoff."""


def _is_not_found(exc: Exception) -> bool:
    """
    True when the API said "this policy does not exist" (404 / NOT_FOUND).

    ``_fmt_exc`` does not always render the status as "HTTP 404" (a mocked or wrapped
    error can read "404 Not Found"), and an HttpError carries the code on ``resp``, so
    check both. Only this case means "constraint not configured"; a 403 or a timeout
    means the policy was never read.
    """
    resp = getattr(exc, "resp", None)
    if getattr(resp, "status", None) == 404:
        return True
    text = _fmt_exc(exc).lower()
    return "404" in text or "not found" in text or "notfound" in text


class OrgPolicyCollector(BaseCollector):
    name = "org_policy"
    required_apis = ["orgpolicy.googleapis.com"]

    def collect(
        self,
        inventory: ResourceInventory,
        project_ids: list[str],
        organization_id: str | None = None,
    ) -> None:
        orgpolicy = self.build_client(inventory, "orgpolicy", "v2")
        if orgpolicy is None:
            return

        if organization_id:
            resource = f"organizations/{organization_id}"
            try:
                self._collect_policies(orgpolicy, inventory, resource)
            except Exception as exc:
                fmt = _fmt_exc(exc)
                logger.warning("Org Policy collection failed for %s: %s", resource, fmt)
                # An unreadable policy is not an absent policy: CMN-005/GEM-050 must not
                # report "not enforced" from a failed read.
                self.record_collector_error(
                    inventory, None, f"org policy unreadable for {resource}: {fmt}"
                )

        self._collect_effective(inventory, project_ids, orgpolicy)

    def _collect_effective(
        self, inventory: ResourceInventory, project_ids: list[str], first_client: Any
    ) -> None:
        """Effective policy of :data:`PROJECT_CONSTRAINTS` for every project."""
        if not project_ids:
            return
        local = threading.local()
        clients = [first_client]  # the first worker reuses the client already built
        lock = threading.Lock()

        def client() -> Any:
            if not hasattr(local, "api"):
                with lock:
                    local.api = clients.pop() if clients else None
                if local.api is None:
                    local.api = self.build_client(inventory, "orgpolicy", "v2")
            return local.api

        def read(project_id: str) -> tuple[list[OrgPolicy], str | None]:
            api = client()
            if api is None:
                return [], "orgpolicy client unavailable"
            policies: list[OrgPolicy] = []
            for constraint in PROJECT_CONSTRAINTS:
                name = f"projects/{project_id}/policies/{constraint.removeprefix('constraints/')}"
                try:
                    policy = (
                        api.projects()
                        .policies()
                        .getEffectivePolicy(name=name)
                        .execute(num_retries=RETRIES)
                    )
                except Exception as exc:
                    if _is_not_found(exc):
                        continue  # a constraint this organization does not have
                    return [], _fmt_exc(exc)
                try:
                    policies.append(
                        OrgPolicy(
                            resource=f"projects/{project_id}",
                            constraint=constraint,
                            policy=policy or {},
                            effective=True,
                        )
                    )
                except Exception as exc:  # an unexpected payload is a gap, not a crash
                    return [], _fmt_exc(exc)
            return policies, None

        workers = max(1, min(MAX_WORKERS, len(project_ids)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(read, project_ids))
        for project_id, (policies, error) in zip(project_ids, results, strict=True):
            if error is not None:
                logger.warning("Effective org policy unreadable for %s: %s", project_id, error)
                self.record_skipped_api(inventory, project_id, "orgpolicy.googleapis.com", error)
                continue
            inventory.org_policies.extend(policies)

    def _collect_policies(
        self, orgpolicy: object, inventory: ResourceInventory, resource: str
    ) -> None:
        for constraint in _RELEVANT_CONSTRAINTS:
            try:
                policy = (
                    orgpolicy.organizations()  # type: ignore
                    .policies()
                    .get(name=f"{resource}/policies/{constraint.replace('constraints/', '')}")
                    .execute()
                    if resource.startswith("organizations/")
                    else (
                        orgpolicy.projects()  # type: ignore
                        .policies()
                        .get(name=f"{resource}/policies/{constraint.replace('constraints/', '')}")
                        .execute()
                    )
                )
                inventory.org_policies.append(
                    OrgPolicy(
                        resource=resource,
                        constraint=constraint,
                        policy=policy,
                    )
                )
            except Exception as exc:
                fmt = _fmt_exc(exc)
                if _is_not_found(exc):
                    # Genuinely not set = constraint not enforced (important signal)
                    inventory.org_policies.append(
                        OrgPolicy(
                            resource=resource,
                            constraint=constraint,
                            policy={},  # empty = not configured
                        )
                    )
                    continue
                # Anything else (403, transport timeout) means we could not read the
                # policy: recording it as "not configured" would make CM-002/CM-011/
                # GEM-050/CMN-005 report a finding nobody verified.
                logger.warning("Org Policy read failed for %s/%s: %s", resource, constraint, fmt)
                if resource.startswith("projects/"):
                    self.record_skipped_api(
                        inventory, resource.split("/")[-1], "orgpolicy.googleapis.com", fmt
                    )
                else:
                    self.record_collector_error(
                        inventory, None, f"org policy unreadable for {resource}: {fmt}"
                    )
