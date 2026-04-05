"""Tests for Terraform Module Manager."""
import json
import pytest
import sys, os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.terraform_module_manager import (
    TerraformModule, TerraformModuleManager, ModuleStatus,
    RemoteStateConfig, Workspace, DriftReport,
)


@pytest.fixture
def manager():
    return TerraformModuleManager()


@pytest.fixture
def sample_module():
    return TerraformModule(
        name="vnet",
        source="modules/networking/vnet",
        version="2.1.0",
        provider="azurerm",
        resources=["azurerm_virtual_network", "azurerm_subnet"],
        variables=["address_space", "subnets", "resource_group_name"],
        outputs=["vnet_id", "subnet_ids"],
    )


@pytest.fixture
def catalogue_data():
    config_path = os.path.join(os.path.dirname(__file__), "..", "config", "default_modules.json")
    with open(config_path) as f:
        return json.load(f)


# --- Module Registration ---

class TestModuleRegistration:
    def test_register_module(self, manager, sample_module):
        result = manager.register_module(sample_module)
        assert result.name == "vnet"
        assert result.status == ModuleStatus.REGISTERED

    def test_register_duplicate_raises(self, manager, sample_module):
        manager.register_module(sample_module)
        with pytest.raises(ValueError, match="already registered"):
            manager.register_module(sample_module)

    def test_register_module_without_name_raises(self, manager):
        mod = TerraformModule(name="", source="some/source", version="1.0.0", provider="azurerm")
        with pytest.raises(ValueError, match="must have a name"):
            manager.register_module(mod)

    def test_get_module(self, manager, sample_module):
        manager.register_module(sample_module)
        retrieved = manager.get_module("vnet")
        assert retrieved.source == "modules/networking/vnet"

    def test_get_nonexistent_module_raises(self, manager):
        with pytest.raises(KeyError, match="not found"):
            manager.get_module("nonexistent")

    def test_list_modules_all(self, manager):
        manager.register_module(TerraformModule(name="a", source="s/a", version="1.0.0", provider="azurerm"))
        manager.register_module(TerraformModule(name="b", source="s/b", version="1.0.0", provider="aws"))
        assert len(manager.list_modules()) == 2

    def test_list_modules_by_provider(self, manager):
        manager.register_module(TerraformModule(name="a", source="s/a", version="1.0.0", provider="azurerm"))
        manager.register_module(TerraformModule(name="b", source="s/b", version="1.0.0", provider="aws"))
        azurerm = manager.list_modules(provider="azurerm")
        assert len(azurerm) == 1
        assert azurerm[0].name == "a"

    def test_remove_module(self, manager, sample_module):
        manager.register_module(sample_module)
        manager.remove_module("vnet")
        with pytest.raises(KeyError):
            manager.get_module("vnet")

    def test_remove_module_with_dependents_raises(self, manager):
        base = TerraformModule(name="base", source="s/base", version="1.0.0", provider="azurerm")
        dependent = TerraformModule(name="app", source="s/app", version="1.0.0", provider="azurerm", dependencies=["base"])
        manager.register_module(base)
        manager.register_module(dependent)
        with pytest.raises(RuntimeError, match="depend on it"):
            manager.remove_module("base")

    def test_update_module_version(self, manager, sample_module):
        manager.register_module(sample_module)
        updated = manager.update_module_version("vnet", "3.0.0")
        assert updated.version == "3.0.0"

    def test_update_module_version_invalid_semver(self, manager, sample_module):
        manager.register_module(sample_module)
        with pytest.raises(ValueError, match="Invalid semver"):
            manager.update_module_version("vnet", "bad")

    def test_module_to_dict(self, sample_module):
        d = sample_module.to_dict()
        assert d["name"] == "vnet"
        assert d["status"] == "registered"


# --- Dependency Resolution ---

class TestDependencyResolution:
    def test_resolve_no_deps(self, manager):
        mod = TerraformModule(name="standalone", source="s/x", version="1.0.0", provider="azurerm")
        manager.register_module(mod)
        order = manager.resolve_dependencies("standalone")
        assert order == ["standalone"]

    def test_resolve_linear_chain(self, manager):
        a = TerraformModule(name="a", source="s/a", version="1.0.0", provider="azurerm")
        b = TerraformModule(name="b", source="s/b", version="1.0.0", provider="azurerm", dependencies=["a"])
        c = TerraformModule(name="c", source="s/c", version="1.0.0", provider="azurerm", dependencies=["b"])
        manager.register_module(a)
        manager.register_module(b)
        manager.register_module(c)
        order = manager.resolve_dependencies("c")
        assert order == ["a", "b", "c"]

    def test_resolve_circular_raises(self, manager):
        a = TerraformModule(name="a", source="s/a", version="1.0.0", provider="azurerm", dependencies=["b"])
        b = TerraformModule(name="b", source="s/b", version="1.0.0", provider="azurerm", dependencies=["a"])
        manager.register_module(a)
        manager.register_module(b)
        with pytest.raises(RuntimeError, match="Circular dependency"):
            manager.resolve_dependencies("a")

    def test_validate_dependencies_ok(self, manager):
        a = TerraformModule(name="a", source="s/a", version="1.0.0", provider="azurerm")
        b = TerraformModule(name="b", source="s/b", version="1.0.0", provider="azurerm", dependencies=["a"])
        manager.register_module(a)
        manager.register_module(b)
        assert manager.validate_dependencies() == []

    def test_validate_dependencies_missing(self, manager):
        b = TerraformModule(name="b", source="s/b", version="1.0.0", provider="azurerm", dependencies=["missing"])
        manager.register_module(b)
        issues = manager.validate_dependencies()
        assert len(issues) == 1
        assert "unregistered" in issues[0]


# --- Workspace Management ---

class TestWorkspaceManagement:
    def test_create_workspace(self, manager):
        ws = manager.create_workspace("dev-uk", "dev")
        assert ws.name == "dev-uk"
        assert ws.environment == "dev"

    def test_create_workspace_invalid_env(self, manager):
        with pytest.raises(ValueError, match="Invalid environment"):
            manager.create_workspace("ws", "invalid")

    def test_create_workspace_invalid_name(self, manager):
        with pytest.raises(ValueError, match="invalid"):
            manager.create_workspace("A", "dev")

    def test_create_duplicate_workspace_raises(self, manager):
        manager.create_workspace("dev-uk", "dev")
        with pytest.raises(ValueError, match="already exists"):
            manager.create_workspace("dev-uk", "dev")

    def test_list_workspaces_by_env(self, manager):
        manager.create_workspace("dev-uk", "dev")
        manager.create_workspace("prod-uk", "prod")
        devs = manager.list_workspaces(environment="dev")
        assert len(devs) == 1

    def test_deploy_module_to_workspace(self, manager, sample_module):
        manager.register_module(sample_module)
        manager.create_workspace("dev-uk", "dev")
        result = manager.deploy_module_to_workspace("vnet", "dev-uk")
        assert result["module"] == "vnet"
        assert sample_module.status == ModuleStatus.DEPLOYED
        ws = manager.get_workspace("dev-uk")
        assert "vnet" in ws.deployed_modules


# --- Remote State ---

class TestRemoteState:
    def test_configure_remote_state(self, manager):
        config = RemoteStateConfig("azurerm", "rg-state", "ststate", "tfstate")
        result = manager.configure_remote_state(config)
        assert result.backend == "azurerm"

    def test_state_key_generation(self):
        config = RemoteStateConfig("azurerm", "rg", "st", "cont")
        key = config.state_key("dev", "vnet")
        assert key == "terraform/dev/vnet.tfstate"

    def test_generate_backend_hcl(self, manager):
        config = RemoteStateConfig("azurerm", "rg-state", "ststate", "tfstate")
        manager.configure_remote_state(config)
        hcl = manager.generate_backend_config("dev", "vnet")
        assert 'backend "azurerm"' in hcl
        assert "terraform/dev/vnet.tfstate" in hcl

    def test_get_remote_state_not_configured(self, manager):
        with pytest.raises(RuntimeError, match="not configured"):
            manager.get_remote_state()


# --- Drift Detection ---

class TestDriftDetection:
    def test_detect_no_drift(self, manager, sample_module):
        manager.register_module(sample_module)
        ws = manager.create_workspace("dev-uk", "dev")
        manager.deploy_module_to_workspace("vnet", "dev-uk")
        report = manager.detect_drift("vnet", "dev-uk")
        assert report.is_clean

    def test_detect_drift_with_changes(self, manager, sample_module):
        manager.register_module(sample_module)
        ws = manager.create_workspace("dev-uk", "dev", {
            "azurerm_virtual_network.address_space": "10.0.0.0/16"
        })
        manager.deploy_module_to_workspace("vnet", "dev-uk")
        state = {"azurerm_virtual_network": {"address_space": "10.1.0.0/16"}}
        report = manager.detect_drift("vnet", "dev-uk", current_state=state)
        assert not report.is_clean
        assert len(report.changes) == 1
        assert sample_module.status == ModuleStatus.DRIFTED

    def test_drift_report_summary(self):
        report = DriftReport("vnet", "dev")
        assert "No drift" in report.summary()
        report.add_change("res", "attr", "a", "b")
        assert "1 change" in report.summary()


# --- HCL Generation ---

class TestHCLGeneration:
    def test_generate_module_call(self, manager, sample_module):
        manager.register_module(sample_module)
        hcl = manager.generate_module_call("vnet", {"address_space": "10.0.0.0/16"})
        assert 'module "vnet"' in hcl
        assert 'source  = "modules/networking/vnet"' in hcl
        assert 'address_space = "10.0.0.0/16"' in hcl


# --- Catalogue Import ---

class TestCatalogueImport:
    def test_load_catalogue(self, manager, catalogue_data):
        count = manager.load_catalogue(catalogue_data)
        assert count == 5
        assert len(manager.list_modules()) == 5
        assert manager.get_remote_state().backend == "azurerm"

    def test_export_registry(self, manager, sample_module):
        manager.register_module(sample_module)
        manager.create_workspace("dev-uk", "dev")
        export = manager.export_registry()
        assert len(export["modules"]) == 1
        assert len(export["workspaces"]) == 1
