"""Permission and identity-hygiene assessment.

Inputs are plain data (directory users with groups, Keycloak accounts with MFA state, the RBAC policy and reader
probe results), so every rule can be unit-tested without containers. Findings are indicators for review, not verdicts.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

from .rbac import Policy, effective_permissions

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    id: str
    severity: str
    subject: str
    title: str
    evidence: list[str]
    recommendation: str
    control_reference: str
    rule: str = ""


@dataclass
class Identity:
    uid: str
    groups: list[str]                 # directory groups (source of truth for membership)
    in_directory: bool
    kc_enabled: bool | None = None    # None when no IdP account exists
    kc_groups: list[str] = field(default_factory=list)
    mfa_enrolled: bool | None = None
    kc_only_roles: list[str] = field(default_factory=list)


def _privileged_roles(policy: Policy) -> set[str]:
    return set(policy.privileged_roles) | set(policy.require_mfa_for_roles)


def assess(policy: Policy, identities: list[Identity], reader_findings: dict[str, bool]) -> list[Finding]:
    out: list[Finding] = []
    priv = _privileged_roles(policy)
    for i in identities:
        roles = sorted({r for g in i.groups for r in policy.group_roles.get(g, [])})
        privileged = sorted(set(roles) & priv) or [r for r in i.kc_only_roles if r in priv]

        if i.in_directory and not i.groups:
            out.append(Finding("IAM-001", "medium", i.uid, "Directory account has no group membership",
                               ["directory groups: none"],
                               "Confirm whether the account is still needed. Disable unused accounts; assign least-privilege groups otherwise.",
                               "NIST SP 800-53 AC-2 (account management)", "orphan-account"))

        if not i.in_directory and i.kc_enabled:
            out.append(Finding("IAM-002", "critical" if privileged else "high", i.uid,
                               "Enabled identity-provider account has no directory record",
                               [f"exists in identity provider, enabled, roles {sorted(i.kc_only_roles) or 'none'}",
                                "absent from the authoritative directory"],
                               "Identify the owner. Disable the account or bring it under directory management with a named owner.",
                               "NIST SP 800-53 AC-2 (account management); IA-4 (identifier management)", "unmanaged-account"))

        if privileged and i.in_directory:
            hits = [g for g in i.groups if g in policy.contractor_groups]
            if hits:
                out.append(Finding("IAM-003", "critical", i.uid, "Contractor holds a privileged role",
                                   [f"groups {i.groups}", f"privileged roles {privileged}"],
                                   "Remove the privileged group or replace with a time-bound, approved elevation.",
                                   "NIST SP 800-53 AC-6 (least privilege); AC-2 (account management)", "contractor-privilege"))

        if privileged and i.mfa_enrolled is False:
            out.append(Finding("IAM-004", "high", i.uid, "Privileged account without multi-factor authentication",
                               [f"privileged roles {privileged}", "no OTP credential registered in the identity provider"],
                               "Require MFA enrolment (required action) before the next privileged session; review sign-in logs since grant.",
                               "NIST SP 800-53 IA-2(1) (multi-factor authentication)", "privileged-no-mfa"))

        for sod in policy.separation_of_duties:
            if set(sod["groups"]) <= set(i.groups):
                out.append(Finding("IAM-005", "high", i.uid, f"Separation-of-duties conflict: {sod['name']}",
                                   [f"groups {i.groups}", sod.get("reason", "")],
                                   "Remove one of the conflicting memberships or document a compensating control approved by the risk owner.",
                                   "NIST SP 800-53 AC-5 (separation of duties)", "sod-conflict"))

        if i.in_directory and i.kc_enabled is not None and set(i.kc_groups) != set(i.groups):
            out.append(Finding("IAM-006", "medium", i.uid, "Group membership drift between directory and identity provider",
                               [f"directory {sorted(i.groups)}", f"identity provider {sorted(i.kc_groups)}"],
                               "Re-run provisioning or sync; investigate who changed membership outside the directory.",
                               "NIST SP 800-53 AC-2(4) (automated audit actions)", "membership-drift"))

    if reader_findings.get("can_read_clients"):
        out.append(Finding("IAM-007", "low", "iamlab-reader", "Read-only API client can read client configuration",
                           ["the reader client's service account can list clients in the realm (probe result)",
                            "its intended scope was users and groups only"],
                           "Replace the built-in roles with a custom role that only grants view-users and query-groups, if the platform allows it; re-probe.",
                           "NIST SP 800-53 AC-6 (least privilege)", "reader-overscope"))
    out.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.id, f.subject))
    return out


def identity_view(policy: Policy, i: Identity) -> dict:
    """Roles come from directory groups; accounts that exist only in the identity provider contribute their realm roles."""
    roles = {r for g in i.groups for r in policy.group_roles.get(g, [])} | (set(i.kc_only_roles) if not i.in_directory else set())
    perms = {p for r in roles for p in policy.role_permissions.get(r, [])}
    return {**asdict(i), "roles": sorted(roles), "permissions": sorted(perms)}
