"""Role-based access control: default-deny evaluation with an explanation of every decision."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Policy:
    group_roles: dict[str, list[str]]
    role_permissions: dict[str, list[str]]
    privileged_roles: list[str]
    separation_of_duties: list[dict]
    contractor_groups: list[str]
    require_mfa_for_roles: list[str]

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        try:
            d = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise PolicyError(f"cannot load policy: {exc}") from exc
        p = cls(d.get("group_roles", {}), d.get("role_permissions", {}), d.get("privileged_roles", []),
                d.get("separation_of_duties", []), d.get("contractor_groups", []), d.get("require_mfa_for_roles", []))
        p.validate()
        return p

    def validate(self) -> None:
        known = set(self.role_permissions)
        for g, roles in self.group_roles.items():
            for r in roles:
                if r not in known:
                    raise PolicyError(f"group {g} maps to undefined role {r}")
        for r in self.privileged_roles + self.require_mfa_for_roles:
            if r not in known:
                raise PolicyError(f"undefined role {r} referenced")
        for sod in self.separation_of_duties:
            if len(sod.get("groups", [])) < 2:
                raise PolicyError(f"SoD rule {sod.get('name')} needs at least two groups")


@dataclass
class Decision:
    allowed: bool
    permission: str
    reasons: list[str] = field(default_factory=list)
    granting_groups: list[str] = field(default_factory=list)
    granting_roles: list[str] = field(default_factory=list)


def roles_for(policy: Policy, groups: list[str]) -> dict[str, list[str]]:
    """Map each role to the groups that grant it."""
    out: dict[str, list[str]] = {}
    for g in groups:
        for r in policy.group_roles.get(g, []):
            out.setdefault(r, []).append(g)
    return out


def effective_permissions(policy: Policy, groups: list[str]) -> dict[str, list[str]]:
    """Permission -> roles that grant it, for a user with the given directory groups."""
    perms: dict[str, list[str]] = {}
    for role in roles_for(policy, groups):
        for perm in policy.role_permissions.get(role, []):
            perms.setdefault(perm, []).append(role)
    return perms


def check(policy: Policy, groups: list[str], permission: str, mfa: bool = False) -> Decision:
    """Default deny. Allowed only if a role granted through one of the user's groups carries the permission, and MFA is
    present when the granting role requires it."""
    roles = roles_for(policy, groups)
    granting = sorted({r for r, rs in roles.items() if permission in policy.role_permissions.get(r, [])})
    if not granting:
        return Decision(False, permission, [f"no role held through groups {groups or '[]'} grants {permission}"])
    needs_mfa = [r for r in granting if r in policy.require_mfa_for_roles]
    if needs_mfa and not mfa:
        return Decision(False, permission, [f"role(s) {needs_mfa} require multi-factor authentication, which is not enrolled"],
                        sorted({g for r in granting for g in roles[r]}), granting)
    groups_granting = sorted({g for r in granting for g in roles[r]})
    return Decision(True, permission, [f"granted by role(s) {granting} via group(s) {groups_granting}"], groups_granting, granting)
