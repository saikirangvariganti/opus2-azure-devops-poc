"""
Azure Governance Engine — enforces Azure Policy assignments, RBAC role
definitions, management group hierarchies, resource tagging compliance,
resource lock management, and compliance reporting.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class PolicyEffect(Enum):
    DENY = "deny"
    AUDIT = "audit"
    APPEND = "append"
    DEPLOY_IF_NOT_EXISTS = "deployIfNotExists"
    DISABLED = "disabled"


class LockLevel(Enum):
    CANNOT_DELETE = "CanNotDelete"
    READ_ONLY = "ReadOnly"


@dataclass
class PolicyAssignment:
    name: str
    display_name: str
    effect: PolicyEffect
    scope: str
    parameters: dict[str, Any] = field(default_factory=dict)
    exclusions: list[str] = field(default_factory=list)

    def validate(self) -> list[str]:
        issues = []
        if not self.name:
            issues.append("Policy name is required")
        if not self.scope:
            issues.append("Policy scope is required")
        if not self.scope.startswith("/"):
            issues.append("Scope must be an absolute path starting with '/'")
        return issues

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "display_name": self.display_name,
            "effect": self.effect.value,
            "scope": self.scope,
            "parameters": self.parameters,
            "exclusions": self.exclusions,
        }


@dataclass
class RBACRole:
    name: str
    permissions: list[str] = field(default_factory=list)
    not_permissions: list[str] = field(default_factory=list)
    assignable_scopes: list[str] = field(default_factory=list)
    description: str = ""

    def validate(self) -> list[str]:
        issues = []
        if not self.name:
            issues.append("Role name is required")
        if not self.permissions:
            issues.append("Role must have at least one permission")
        for scope in self.assignable_scopes:
            if not scope.startswith("/"):
                issues.append(f"Invalid scope: {scope}")
        return issues

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "permissions": self.permissions,
            "not_permissions": self.not_permissions,
            "assignable_scopes": self.assignable_scopes,
            "description": self.description,
        }


@dataclass
class RoleAssignment:
    principal_id: str
    role_name: str
    scope: str
    principal_type: str = "ServicePrincipal"

    def validate(self) -> list[str]:
        issues = []
        if not self.principal_id:
            issues.append("principal_id is required")
        if not self.role_name:
            issues.append("role_name is required")
        if not self.scope.startswith("/"):
            issues.append("Scope must start with '/'")
        return issues

    def to_dict(self) -> dict:
        return {
            "principal_id": self.principal_id,
            "role_name": self.role_name,
            "scope": self.scope,
            "principal_type": self.principal_type,
        }


@dataclass
class ManagementGroup:
    name: str
    display_name: str
    parent: str | None = None
    children: list[str] = field(default_factory=list)

    def scope_path(self) -> str:
        return f"/providers/Microsoft.Management/managementGroups/{self.name}"

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "display_name": self.display_name,
            "parent": self.parent,
            "children": self.children,
        }


@dataclass
class ResourceLock:
    name: str
    resource_id: str
    lock_level: LockLevel
    notes: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "resource_id": self.resource_id,
            "lock_level": self.lock_level.value,
            "notes": self.notes,
        }


@dataclass
class TagComplianceResult:
    resource_id: str
    resource_type: str
    existing_tags: dict[str, str]
    missing_tags: list[str]
    is_compliant: bool

    def to_dict(self) -> dict:
        return {
            "resource_id": self.resource_id,
            "resource_type": self.resource_type,
            "existing_tags": self.existing_tags,
            "missing_tags": self.missing_tags,
            "is_compliant": self.is_compliant,
        }


class AzureGovernanceEngine:
    def __init__(self):
        self._policies: dict[str, PolicyAssignment] = {}
        self._roles: dict[str, RBACRole] = {}
        self._role_assignments: list[RoleAssignment] = []
        self._management_groups: dict[str, ManagementGroup] = {}
        self._resource_locks: dict[str, ResourceLock] = {}
        self._required_tags: list[str] = []
        self._compliance_results: list[TagComplianceResult] = []

    # --- Policy Management ---

    def add_policy(self, policy: PolicyAssignment) -> PolicyAssignment:
        issues = policy.validate()
        if issues:
            raise ValueError(f"Invalid policy: {'; '.join(issues)}")
        if policy.name in self._policies:
            raise ValueError(f"Policy '{policy.name}' already exists")
        self._policies[policy.name] = policy
        return policy

    def get_policy(self, name: str) -> PolicyAssignment:
        if name not in self._policies:
            raise KeyError(f"Policy '{name}' not found")
        return self._policies[name]

    def list_policies(self, effect: PolicyEffect | None = None) -> list[PolicyAssignment]:
        policies = list(self._policies.values())
        if effect:
            policies = [p for p in policies if p.effect == effect]
        return sorted(policies, key=lambda p: p.name)

    def remove_policy(self, name: str) -> None:
        if name not in self._policies:
            raise KeyError(f"Policy '{name}' not found")
        del self._policies[name]

    def evaluate_resource(self, resource: dict) -> list[dict]:
        """Evaluate a resource dict against all active policies."""
        violations = []
        for policy in self._policies.values():
            if policy.effect == PolicyEffect.DISABLED:
                continue
            resource_scope = resource.get("scope", "")
            if not resource_scope.startswith(policy.scope.rstrip("/")):
                continue
            if policy.name == "require-tags":
                tags = resource.get("tags", {})
                required = policy.parameters.get("required_tags", self._required_tags)
                missing = [t for t in required if t not in tags]
                if missing:
                    violations.append({
                        "policy": policy.name,
                        "effect": policy.effect.value,
                        "reason": f"Missing required tags: {missing}",
                    })
            elif policy.name == "allowed-locations":
                allowed = policy.parameters.get("allowed_values", [])
                location = resource.get("location", "")
                if allowed and location not in allowed:
                    violations.append({
                        "policy": policy.name,
                        "effect": policy.effect.value,
                        "reason": f"Location '{location}' not in allowed list: {allowed}",
                    })
            elif policy.name == "allowed-vm-skus":
                allowed = policy.parameters.get("allowed_values", [])
                sku = resource.get("sku", "")
                if allowed and sku and sku not in allowed:
                    violations.append({
                        "policy": policy.name,
                        "effect": policy.effect.value,
                        "reason": f"SKU '{sku}' not in allowed list: {allowed}",
                    })
        return violations

    # --- RBAC Management ---

    def add_role(self, role: RBACRole) -> RBACRole:
        issues = role.validate()
        if issues:
            raise ValueError(f"Invalid role: {'; '.join(issues)}")
        if role.name in self._roles:
            raise ValueError(f"Role '{role.name}' already exists")
        self._roles[role.name] = role
        return role

    def get_role(self, name: str) -> RBACRole:
        if name not in self._roles:
            raise KeyError(f"Role '{name}' not found")
        return self._roles[name]

    def list_roles(self) -> list[RBACRole]:
        return sorted(self._roles.values(), key=lambda r: r.name)

    def remove_role(self, name: str) -> None:
        if name not in self._roles:
            raise KeyError(f"Role '{name}' not found")
        # Check for active assignments
        active = [a for a in self._role_assignments if a.role_name == name]
        if active:
            raise RuntimeError(f"Cannot remove role '{name}': {len(active)} active assignment(s)")
        del self._roles[name]

    def assign_role(self, assignment: RoleAssignment) -> RoleAssignment:
        issues = assignment.validate()
        if issues:
            raise ValueError(f"Invalid assignment: {'; '.join(issues)}")
        if assignment.role_name not in self._roles:
            raise KeyError(f"Role '{assignment.role_name}' not found")
        self._role_assignments.append(assignment)
        return assignment

    def list_role_assignments(self, role_name: str | None = None,
                               principal_id: str | None = None) -> list[RoleAssignment]:
        assignments = self._role_assignments
        if role_name:
            assignments = [a for a in assignments if a.role_name == role_name]
        if principal_id:
            assignments = [a for a in assignments if a.principal_id == principal_id]
        return assignments

    def revoke_role_assignment(self, principal_id: str, role_name: str, scope: str) -> bool:
        for i, a in enumerate(self._role_assignments):
            if a.principal_id == principal_id and a.role_name == role_name and a.scope == scope:
                self._role_assignments.pop(i)
                return True
        return False

    # --- Management Group Hierarchy ---

    def add_management_group(self, mg: ManagementGroup) -> ManagementGroup:
        if mg.name in self._management_groups:
            raise ValueError(f"Management group '{mg.name}' already exists")
        if mg.parent and mg.parent not in self._management_groups:
            raise KeyError(f"Parent management group '{mg.parent}' not found")
        self._management_groups[mg.name] = mg
        if mg.parent:
            self._management_groups[mg.parent].children.append(mg.name)
        return mg

    def get_management_group(self, name: str) -> ManagementGroup:
        if name not in self._management_groups:
            raise KeyError(f"Management group '{name}' not found")
        return self._management_groups[name]

    def list_management_groups(self) -> list[ManagementGroup]:
        return sorted(self._management_groups.values(), key=lambda m: m.name)

    def get_hierarchy(self, root_name: str | None = None) -> dict:
        """Returns nested dict representation of the management group hierarchy."""
        roots = []
        if root_name:
            roots = [self.get_management_group(root_name)]
        else:
            roots = [mg for mg in self._management_groups.values() if mg.parent is None]

        def _build_tree(mg: ManagementGroup) -> dict:
            return {
                "name": mg.name,
                "display_name": mg.display_name,
                "children": [_build_tree(self._management_groups[c]) for c in mg.children],
            }

        return {"hierarchy": [_build_tree(r) for r in roots]}

    # --- Resource Locks ---

    def add_resource_lock(self, lock: ResourceLock) -> ResourceLock:
        if lock.name in self._resource_locks:
            raise ValueError(f"Lock '{lock.name}' already exists")
        self._resource_locks[lock.name] = lock
        return lock

    def get_resource_lock(self, name: str) -> ResourceLock:
        if name not in self._resource_locks:
            raise KeyError(f"Lock '{name}' not found")
        return self._resource_locks[name]

    def list_resource_locks(self, level: LockLevel | None = None) -> list[ResourceLock]:
        locks = list(self._resource_locks.values())
        if level:
            locks = [lk for lk in locks if lk.lock_level == level]
        return sorted(locks, key=lambda lk: lk.name)

    def remove_resource_lock(self, name: str) -> None:
        if name not in self._resource_locks:
            raise KeyError(f"Lock '{name}' not found")
        del self._resource_locks[name]

    # --- Tag Compliance ---

    def set_required_tags(self, tags: list[str]) -> None:
        self._required_tags = list(tags)

    def get_required_tags(self) -> list[str]:
        return list(self._required_tags)

    def check_tag_compliance(self, resource_id: str, resource_type: str,
                              tags: dict[str, str]) -> TagComplianceResult:
        missing = [t for t in self._required_tags if t not in tags]
        result = TagComplianceResult(
            resource_id=resource_id,
            resource_type=resource_type,
            existing_tags=dict(tags),
            missing_tags=missing,
            is_compliant=len(missing) == 0,
        )
        self._compliance_results.append(result)
        return result

    def get_compliance_report(self) -> dict:
        total = len(self._compliance_results)
        compliant = sum(1 for r in self._compliance_results if r.is_compliant)
        return {
            "total_resources": total,
            "compliant": compliant,
            "non_compliant": total - compliant,
            "compliance_pct": round(compliant / total * 100, 1) if total > 0 else 100.0,
            "results": [r.to_dict() for r in self._compliance_results],
        }

    def clear_compliance_results(self) -> None:
        self._compliance_results.clear()

    # --- Catalogue Import ---

    def load_governance_config(self, config_data: dict) -> dict[str, int]:
        counts = {"policies": 0, "roles": 0, "management_groups": 0}
        # Load management groups first (need parent refs)
        for mg_data in config_data.get("management_groups", []):
            if mg_data["name"] not in self._management_groups:
                mg = ManagementGroup(
                    name=mg_data["name"],
                    display_name=mg_data["display_name"],
                    parent=mg_data.get("parent"),
                )
                try:
                    self.add_management_group(mg)
                    counts["management_groups"] += 1
                except (ValueError, KeyError):
                    pass  # Skip if parent not yet loaded (ordering issue)
        # Retry for ordering
        for mg_data in config_data.get("management_groups", []):
            if mg_data["name"] not in self._management_groups:
                mg = ManagementGroup(
                    name=mg_data["name"],
                    display_name=mg_data["display_name"],
                    parent=mg_data.get("parent"),
                )
                try:
                    self.add_management_group(mg)
                    counts["management_groups"] += 1
                except (ValueError, KeyError):
                    pass

        for pol_data in config_data.get("policies", []):
            policy = PolicyAssignment(
                name=pol_data["name"],
                display_name=pol_data["display_name"],
                effect=PolicyEffect(pol_data["effect"]),
                scope=pol_data["scope"],
                parameters={k: v for k, v in pol_data.items()
                           if k not in ("name", "display_name", "effect", "scope")},
            )
            try:
                self.add_policy(policy)
                counts["policies"] += 1
            except ValueError:
                pass

        for role_data in config_data.get("rbac_roles", []):
            role = RBACRole(
                name=role_data["name"],
                permissions=role_data.get("permissions", []),
                assignable_scopes=role_data.get("assignable_scopes", []),
            )
            try:
                self.add_role(role)
                counts["roles"] += 1
            except ValueError:
                pass

        return counts

    # --- Export ---

    def export_governance(self) -> dict:
        return {
            "policies": [p.to_dict() for p in self.list_policies()],
            "roles": [r.to_dict() for r in self.list_roles()],
            "role_assignments": [a.to_dict() for a in self._role_assignments],
            "management_groups": [mg.to_dict() for mg in self.list_management_groups()],
            "resource_locks": [lk.to_dict() for lk in self.list_resource_locks()],
            "required_tags": self._required_tags,
        }
