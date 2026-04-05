"""Tests for Azure Governance Engine."""
import json
import pytest
import sys, os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.azure_governance import (
    AzureGovernanceEngine, PolicyAssignment, PolicyEffect,
    RBACRole, RoleAssignment, ManagementGroup, ResourceLock,
    LockLevel, TagComplianceResult,
)


@pytest.fixture
def engine():
    return AzureGovernanceEngine()


@pytest.fixture
def tag_policy():
    return PolicyAssignment(
        name="require-tags",
        display_name="Require mandatory tags",
        effect=PolicyEffect.DENY,
        scope="/providers/Microsoft.Management/managementGroups/mg-production",
        parameters={"required_tags": ["Environment", "CostCenter", "Owner"]},
    )


@pytest.fixture
def location_policy():
    return PolicyAssignment(
        name="allowed-locations",
        display_name="Restrict locations",
        effect=PolicyEffect.DENY,
        scope="/providers/Microsoft.Management/managementGroups/mg-root",
        parameters={"allowed_values": ["uksouth", "ukwest"]},
    )


@pytest.fixture
def deployer_role():
    return RBACRole(
        name="Terraform-Deployer",
        permissions=["Microsoft.Resources/deployments/*", "Microsoft.Network/virtualNetworks/*"],
        assignable_scopes=["/subscriptions/sub-123"],
    )


@pytest.fixture
def governance_config():
    config_path = os.path.join(os.path.dirname(__file__), "..", "config", "governance_policies.json")
    with open(config_path) as f:
        return json.load(f)


# --- Policy Management ---

class TestPolicyManagement:
    def test_add_policy(self, engine, tag_policy):
        result = engine.add_policy(tag_policy)
        assert result.name == "require-tags"

    def test_add_duplicate_policy_raises(self, engine, tag_policy):
        engine.add_policy(tag_policy)
        with pytest.raises(ValueError, match="already exists"):
            engine.add_policy(tag_policy)

    def test_invalid_policy_no_scope(self, engine):
        bad = PolicyAssignment(name="bad", display_name="Bad", effect=PolicyEffect.DENY, scope="")
        with pytest.raises(ValueError, match="scope is required"):
            engine.add_policy(bad)

    def test_get_policy(self, engine, tag_policy):
        engine.add_policy(tag_policy)
        assert engine.get_policy("require-tags").display_name == "Require mandatory tags"

    def test_get_nonexistent_policy_raises(self, engine):
        with pytest.raises(KeyError):
            engine.get_policy("missing")

    def test_list_policies_by_effect(self, engine, tag_policy):
        audit = PolicyAssignment(name="audit-x", display_name="Audit", effect=PolicyEffect.AUDIT, scope="/sub")
        engine.add_policy(tag_policy)
        engine.add_policy(audit)
        deny_only = engine.list_policies(effect=PolicyEffect.DENY)
        assert len(deny_only) == 1

    def test_remove_policy(self, engine, tag_policy):
        engine.add_policy(tag_policy)
        engine.remove_policy("require-tags")
        with pytest.raises(KeyError):
            engine.get_policy("require-tags")

    def test_evaluate_tag_violation(self, engine, tag_policy):
        engine.add_policy(tag_policy)
        resource = {
            "scope": "/providers/Microsoft.Management/managementGroups/mg-production/sub",
            "tags": {"Environment": "dev"},
        }
        violations = engine.evaluate_resource(resource)
        assert len(violations) == 1
        assert "Missing required tags" in violations[0]["reason"]

    def test_evaluate_location_violation(self, engine, location_policy):
        engine.add_policy(location_policy)
        resource = {
            "scope": "/providers/Microsoft.Management/managementGroups/mg-root/sub",
            "location": "eastus",
        }
        violations = engine.evaluate_resource(resource)
        assert len(violations) == 1
        assert "eastus" in violations[0]["reason"]

    def test_evaluate_compliant_resource(self, engine, tag_policy):
        engine.add_policy(tag_policy)
        resource = {
            "scope": "/providers/Microsoft.Management/managementGroups/mg-production/sub",
            "tags": {"Environment": "dev", "CostCenter": "123", "Owner": "team"},
        }
        violations = engine.evaluate_resource(resource)
        assert len(violations) == 0


# --- RBAC Management ---

class TestRBACManagement:
    def test_add_role(self, engine, deployer_role):
        result = engine.add_role(deployer_role)
        assert result.name == "Terraform-Deployer"

    def test_add_role_no_permissions_raises(self, engine):
        bad = RBACRole(name="empty", permissions=[], assignable_scopes=["/sub"])
        with pytest.raises(ValueError, match="at least one permission"):
            engine.add_role(bad)

    def test_assign_role(self, engine, deployer_role):
        engine.add_role(deployer_role)
        assignment = RoleAssignment(
            principal_id="sp-123", role_name="Terraform-Deployer", scope="/subscriptions/sub-123"
        )
        result = engine.assign_role(assignment)
        assert result.principal_id == "sp-123"

    def test_assign_nonexistent_role_raises(self, engine):
        assignment = RoleAssignment(principal_id="sp-123", role_name="missing", scope="/sub")
        with pytest.raises(KeyError, match="not found"):
            engine.assign_role(assignment)

    def test_list_role_assignments_by_role(self, engine, deployer_role):
        engine.add_role(deployer_role)
        engine.assign_role(RoleAssignment("sp-1", "Terraform-Deployer", "/sub"))
        engine.assign_role(RoleAssignment("sp-2", "Terraform-Deployer", "/sub"))
        assignments = engine.list_role_assignments(role_name="Terraform-Deployer")
        assert len(assignments) == 2

    def test_revoke_role_assignment(self, engine, deployer_role):
        engine.add_role(deployer_role)
        engine.assign_role(RoleAssignment("sp-1", "Terraform-Deployer", "/sub"))
        revoked = engine.revoke_role_assignment("sp-1", "Terraform-Deployer", "/sub")
        assert revoked is True
        assert len(engine.list_role_assignments()) == 0

    def test_remove_role_with_assignments_raises(self, engine, deployer_role):
        engine.add_role(deployer_role)
        engine.assign_role(RoleAssignment("sp-1", "Terraform-Deployer", "/sub"))
        with pytest.raises(RuntimeError, match="active assignment"):
            engine.remove_role("Terraform-Deployer")


# --- Management Groups ---

class TestManagementGroups:
    def test_add_root_group(self, engine):
        mg = ManagementGroup(name="mg-root", display_name="Root")
        engine.add_management_group(mg)
        assert engine.get_management_group("mg-root").display_name == "Root"

    def test_add_child_group(self, engine):
        engine.add_management_group(ManagementGroup(name="mg-root", display_name="Root"))
        engine.add_management_group(ManagementGroup(name="mg-prod", display_name="Prod", parent="mg-root"))
        root = engine.get_management_group("mg-root")
        assert "mg-prod" in root.children

    def test_add_group_with_missing_parent_raises(self, engine):
        with pytest.raises(KeyError, match="not found"):
            engine.add_management_group(ManagementGroup(name="child", display_name="C", parent="missing"))

    def test_hierarchy(self, engine):
        engine.add_management_group(ManagementGroup(name="mg-root", display_name="Root"))
        engine.add_management_group(ManagementGroup(name="mg-dev", display_name="Dev", parent="mg-root"))
        hierarchy = engine.get_hierarchy()
        assert len(hierarchy["hierarchy"]) == 1
        assert len(hierarchy["hierarchy"][0]["children"]) == 1

    def test_scope_path(self):
        mg = ManagementGroup(name="mg-prod", display_name="Production")
        assert mg.scope_path() == "/providers/Microsoft.Management/managementGroups/mg-prod"


# --- Resource Locks ---

class TestResourceLocks:
    def test_add_lock(self, engine):
        lock = ResourceLock(name="prod-lock", resource_id="/sub/rg/res", lock_level=LockLevel.CANNOT_DELETE)
        engine.add_resource_lock(lock)
        assert engine.get_resource_lock("prod-lock").lock_level == LockLevel.CANNOT_DELETE

    def test_list_locks_by_level(self, engine):
        engine.add_resource_lock(ResourceLock("a", "/res/a", LockLevel.CANNOT_DELETE))
        engine.add_resource_lock(ResourceLock("b", "/res/b", LockLevel.READ_ONLY))
        ro = engine.list_resource_locks(level=LockLevel.READ_ONLY)
        assert len(ro) == 1

    def test_remove_lock(self, engine):
        engine.add_resource_lock(ResourceLock("a", "/res/a", LockLevel.CANNOT_DELETE))
        engine.remove_resource_lock("a")
        with pytest.raises(KeyError):
            engine.get_resource_lock("a")


# --- Tag Compliance ---

class TestTagCompliance:
    def test_compliant_resource(self, engine):
        engine.set_required_tags(["Environment", "Owner"])
        result = engine.check_tag_compliance("res-1", "vm", {"Environment": "dev", "Owner": "team"})
        assert result.is_compliant

    def test_non_compliant_resource(self, engine):
        engine.set_required_tags(["Environment", "Owner", "CostCenter"])
        result = engine.check_tag_compliance("res-2", "vnet", {"Environment": "dev"})
        assert not result.is_compliant
        assert "Owner" in result.missing_tags

    def test_compliance_report(self, engine):
        engine.set_required_tags(["Env"])
        engine.check_tag_compliance("r1", "vm", {"Env": "dev"})
        engine.check_tag_compliance("r2", "vnet", {})
        report = engine.get_compliance_report()
        assert report["total_resources"] == 2
        assert report["compliant"] == 1
        assert report["compliance_pct"] == 50.0

    def test_clear_results(self, engine):
        engine.set_required_tags(["Env"])
        engine.check_tag_compliance("r1", "vm", {})
        engine.clear_compliance_results()
        report = engine.get_compliance_report()
        assert report["total_resources"] == 0


# --- Config Import and Export ---

class TestConfigImportExport:
    def test_load_governance_config(self, engine, governance_config):
        counts = engine.load_governance_config(governance_config)
        assert counts["policies"] >= 4
        assert counts["roles"] >= 2
        assert counts["management_groups"] >= 3

    def test_export_governance(self, engine, deployer_role, tag_policy):
        engine.add_policy(tag_policy)
        engine.add_role(deployer_role)
        export = engine.export_governance()
        assert len(export["policies"]) == 1
        assert len(export["roles"]) == 1
