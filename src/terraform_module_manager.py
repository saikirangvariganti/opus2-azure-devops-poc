"""
Terraform Module Manager — manages reusable Terraform modules for Azure
resource provisioning, dependency resolution, workspace isolation, remote
state configuration, and drift detection.
"""
from __future__ import annotations

import json
import copy
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ModuleStatus(Enum):
    REGISTERED = "registered"
    VALIDATED = "validated"
    DEPLOYED = "deployed"
    DRIFTED = "drifted"
    DESTROYED = "destroyed"


@dataclass
class TerraformModule:
    name: str
    source: str
    version: str
    provider: str
    resources: list[str] = field(default_factory=list)
    variables: list[str] = field(default_factory=list)
    outputs: list[str] = field(default_factory=list)
    dependencies: list[str] = field(default_factory=list)
    status: ModuleStatus = ModuleStatus.REGISTERED
    tags: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "source": self.source,
            "version": self.version,
            "provider": self.provider,
            "resources": self.resources,
            "variables": self.variables,
            "outputs": self.outputs,
            "dependencies": self.dependencies,
            "status": self.status.value,
            "tags": self.tags,
        }


@dataclass
class RemoteStateConfig:
    backend: str
    resource_group_name: str
    storage_account_name: str
    container_name: str
    key_prefix: str = "terraform"

    def state_key(self, workspace: str, module_name: str) -> str:
        return f"{self.key_prefix}/{workspace}/{module_name}.tfstate"

    def to_hcl(self, workspace: str, module_name: str) -> str:
        return (
            f'terraform {{\n'
            f'  backend "{self.backend}" {{\n'
            f'    resource_group_name  = "{self.resource_group_name}"\n'
            f'    storage_account_name = "{self.storage_account_name}"\n'
            f'    container_name       = "{self.container_name}"\n'
            f'    key                  = "{self.state_key(workspace, module_name)}"\n'
            f'  }}\n'
            f'}}'
        )

    def to_dict(self) -> dict:
        return {
            "backend": self.backend,
            "resource_group_name": self.resource_group_name,
            "storage_account_name": self.storage_account_name,
            "container_name": self.container_name,
            "key_prefix": self.key_prefix,
        }


class Workspace:
    VALID_ENVS = ("dev", "staging", "prod", "sandbox")

    def __init__(self, name: str, environment: str, variables: dict[str, Any] | None = None):
        if environment not in self.VALID_ENVS:
            raise ValueError(f"Invalid environment '{environment}'. Must be one of {self.VALID_ENVS}")
        if not re.match(r"^[a-z][a-z0-9_-]{1,62}$", name):
            raise ValueError(f"Workspace name '{name}' is invalid. Must be lowercase alphanumeric, 2-63 chars")
        self.name = name
        self.environment = environment
        self.variables = variables or {}
        self.deployed_modules: list[str] = []

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "environment": self.environment,
            "variables": self.variables,
            "deployed_modules": self.deployed_modules,
        }


class DriftReport:
    def __init__(self, module_name: str, workspace: str):
        self.module_name = module_name
        self.workspace = workspace
        self.changes: list[dict[str, Any]] = []
        self.is_clean = True

    def add_change(self, resource: str, attribute: str, expected: Any, actual: Any):
        self.changes.append({
            "resource": resource,
            "attribute": attribute,
            "expected": expected,
            "actual": actual,
        })
        self.is_clean = False

    def summary(self) -> str:
        if self.is_clean:
            return f"No drift detected for {self.module_name} in {self.workspace}"
        return (
            f"Drift detected for {self.module_name} in {self.workspace}: "
            f"{len(self.changes)} change(s)"
        )

    def to_dict(self) -> dict:
        return {
            "module_name": self.module_name,
            "workspace": self.workspace,
            "is_clean": self.is_clean,
            "changes": self.changes,
        }


class TerraformModuleManager:
    def __init__(self):
        self._modules: dict[str, TerraformModule] = {}
        self._workspaces: dict[str, Workspace] = {}
        self._remote_state: RemoteStateConfig | None = None
        self._drift_reports: list[DriftReport] = []

    # --- Module Registry ---

    def register_module(self, module: TerraformModule) -> TerraformModule:
        if module.name in self._modules:
            raise ValueError(f"Module '{module.name}' is already registered")
        if not module.name or not module.source:
            raise ValueError("Module must have a name and source")
        self._modules[module.name] = module
        return module

    def get_module(self, name: str) -> TerraformModule:
        if name not in self._modules:
            raise KeyError(f"Module '{name}' not found in registry")
        return self._modules[name]

    def list_modules(self, provider: str | None = None) -> list[TerraformModule]:
        modules = list(self._modules.values())
        if provider:
            modules = [m for m in modules if m.provider == provider]
        return sorted(modules, key=lambda m: m.name)

    def remove_module(self, name: str) -> None:
        if name not in self._modules:
            raise KeyError(f"Module '{name}' not found")
        # Check if any other module depends on this one
        dependents = [m.name for m in self._modules.values() if name in m.dependencies]
        if dependents:
            raise RuntimeError(
                f"Cannot remove '{name}': modules {dependents} depend on it"
            )
        del self._modules[name]

    def update_module_version(self, name: str, new_version: str) -> TerraformModule:
        module = self.get_module(name)
        if not re.match(r"^\d+\.\d+\.\d+$", new_version):
            raise ValueError(f"Invalid semver: {new_version}")
        module.version = new_version
        return module

    # --- Dependency Resolution ---

    def resolve_dependencies(self, module_name: str) -> list[str]:
        """Returns topologically sorted deployment order."""
        visited: set[str] = set()
        order: list[str] = []
        path: set[str] = set()

        def _visit(name: str):
            if name in path:
                raise RuntimeError(f"Circular dependency detected involving '{name}'")
            if name in visited:
                return
            path.add(name)
            mod = self.get_module(name)
            for dep in mod.dependencies:
                if dep not in self._modules:
                    raise KeyError(f"Dependency '{dep}' of '{name}' not found")
                _visit(dep)
            path.discard(name)
            visited.add(name)
            order.append(name)

        _visit(module_name)
        return order

    def validate_dependencies(self) -> list[str]:
        """Validate all modules have resolvable dependencies. Returns list of issues."""
        issues = []
        for mod in self._modules.values():
            for dep in mod.dependencies:
                if dep not in self._modules:
                    issues.append(f"Module '{mod.name}' depends on unregistered '{dep}'")
                if dep == mod.name:
                    issues.append(f"Module '{mod.name}' has self-dependency")
        return issues

    # --- Workspace Management ---

    def create_workspace(self, name: str, environment: str, variables: dict | None = None) -> Workspace:
        if name in self._workspaces:
            raise ValueError(f"Workspace '{name}' already exists")
        ws = Workspace(name, environment, variables)
        self._workspaces[name] = ws
        return ws

    def get_workspace(self, name: str) -> Workspace:
        if name not in self._workspaces:
            raise KeyError(f"Workspace '{name}' not found")
        return self._workspaces[name]

    def list_workspaces(self, environment: str | None = None) -> list[Workspace]:
        workspaces = list(self._workspaces.values())
        if environment:
            workspaces = [w for w in workspaces if w.environment == environment]
        return sorted(workspaces, key=lambda w: w.name)

    def deploy_module_to_workspace(self, module_name: str, workspace_name: str) -> dict:
        mod = self.get_module(module_name)
        ws = self.get_workspace(workspace_name)
        deps = self.resolve_dependencies(module_name)
        for dep_name in deps:
            dep_mod = self.get_module(dep_name)
            if dep_name not in ws.deployed_modules:
                dep_mod.status = ModuleStatus.DEPLOYED
                ws.deployed_modules.append(dep_name)
        mod.status = ModuleStatus.DEPLOYED
        if module_name not in ws.deployed_modules:
            ws.deployed_modules.append(module_name)
        return {"module": module_name, "workspace": workspace_name, "deployed_order": deps}

    # --- Remote State ---

    def configure_remote_state(self, config: RemoteStateConfig) -> RemoteStateConfig:
        self._remote_state = config
        return config

    def get_remote_state(self) -> RemoteStateConfig:
        if not self._remote_state:
            raise RuntimeError("Remote state not configured")
        return self._remote_state

    def generate_backend_config(self, workspace: str, module_name: str) -> str:
        state = self.get_remote_state()
        return state.to_hcl(workspace, module_name)

    # --- Drift Detection ---

    def detect_drift(self, module_name: str, workspace_name: str,
                     current_state: dict[str, Any] | None = None) -> DriftReport:
        mod = self.get_module(module_name)
        ws = self.get_workspace(workspace_name)
        report = DriftReport(module_name, workspace_name)
        if mod.status != ModuleStatus.DEPLOYED:
            return report
        if current_state:
            for resource, attrs in current_state.items():
                if resource in mod.resources:
                    for attr, actual in attrs.items():
                        expected = ws.variables.get(f"{resource}.{attr}")
                        if expected is not None and expected != actual:
                            report.add_change(resource, attr, expected, actual)
        if not report.is_clean:
            mod.status = ModuleStatus.DRIFTED
        self._drift_reports.append(report)
        return report

    def get_drift_reports(self, workspace: str | None = None) -> list[DriftReport]:
        reports = self._drift_reports
        if workspace:
            reports = [r for r in reports if r.workspace == workspace]
        return reports

    # --- Module HCL Generation ---

    def generate_module_call(self, module_name: str, workspace_vars: dict | None = None) -> str:
        mod = self.get_module(module_name)
        lines = [f'module "{mod.name}" {{', f'  source  = "{mod.source}"', f'  version = "{mod.version}"']
        vars_to_use = workspace_vars or {}
        for var in mod.variables:
            val = vars_to_use.get(var, f'var.{var}')
            if isinstance(val, str) and not val.startswith("var."):
                lines.append(f'  {var} = "{val}"')
            else:
                lines.append(f'  {var} = {val}')
        lines.append("}")
        return "\n".join(lines)

    # --- Catalogue Import ---

    def load_catalogue(self, catalogue_data: dict) -> int:
        count = 0
        for mod_data in catalogue_data.get("modules", []):
            mod = TerraformModule(
                name=mod_data["name"],
                source=mod_data["source"],
                version=mod_data["version"],
                provider=mod_data.get("provider", "azurerm"),
                resources=mod_data.get("resources", []),
                variables=mod_data.get("variables", []),
                outputs=mod_data.get("outputs", []),
            )
            self.register_module(mod)
            count += 1
        if "remote_state" in catalogue_data:
            rs = catalogue_data["remote_state"]
            self.configure_remote_state(RemoteStateConfig(
                backend=rs["backend"],
                resource_group_name=rs["config"]["resource_group_name"],
                storage_account_name=rs["config"]["storage_account_name"],
                container_name=rs["config"]["container_name"],
            ))
        return count

    # --- Export ---

    def export_registry(self) -> dict:
        return {
            "modules": [m.to_dict() for m in self.list_modules()],
            "workspaces": [w.to_dict() for w in self.list_workspaces()],
            "remote_state": self._remote_state.to_dict() if self._remote_state else None,
        }
