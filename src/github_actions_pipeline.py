"""
GitHub Actions Pipeline Generator — generates workflow YAML for Terraform
CI/CD pipelines with plan/apply stages, environment approval gates, OIDC
federated credentials, and composite action scaffolding.
"""
from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class TriggerEvent(Enum):
    PUSH = "push"
    PULL_REQUEST = "pull_request"
    WORKFLOW_DISPATCH = "workflow_dispatch"
    SCHEDULE = "schedule"


class EnvironmentTier(Enum):
    DEV = "dev"
    STAGING = "staging"
    PROD = "prod"


@dataclass
class OIDCCredentials:
    client_id: str
    tenant_id: str
    subscription_id: str

    def validate(self) -> list[str]:
        issues = []
        uuid_re = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
        if not re.match(uuid_re, self.client_id):
            issues.append("client_id is not a valid UUID")
        if not re.match(uuid_re, self.tenant_id):
            issues.append("tenant_id is not a valid UUID")
        if not re.match(uuid_re, self.subscription_id):
            issues.append("subscription_id is not a valid UUID")
        return issues

    def to_env_block(self) -> dict[str, str]:
        return {
            "ARM_CLIENT_ID": f"${{{{ secrets.AZURE_CLIENT_ID }}}}",
            "ARM_TENANT_ID": f"${{{{ secrets.AZURE_TENANT_ID }}}}",
            "ARM_SUBSCRIPTION_ID": f"${{{{ secrets.AZURE_SUBSCRIPTION_ID }}}}",
        }

    def to_dict(self) -> dict[str, str]:
        return {
            "client_id": self.client_id,
            "tenant_id": self.tenant_id,
            "subscription_id": self.subscription_id,
        }


@dataclass
class EnvironmentConfig:
    name: str
    tier: EnvironmentTier
    requires_approval: bool = False
    reviewers: list[str] = field(default_factory=list)
    terraform_workspace: str = ""
    variables: dict[str, str] = field(default_factory=dict)
    protection_rules: list[str] = field(default_factory=list)

    def __post_init__(self):
        if not self.terraform_workspace:
            self.terraform_workspace = self.name
        if self.tier == EnvironmentTier.PROD and not self.requires_approval:
            self.requires_approval = True

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "tier": self.tier.value,
            "requires_approval": self.requires_approval,
            "reviewers": self.reviewers,
            "terraform_workspace": self.terraform_workspace,
            "variables": self.variables,
            "protection_rules": self.protection_rules,
        }


@dataclass
class PipelineStep:
    name: str
    uses: str | None = None
    run: str | None = None
    env: dict[str, str] = field(default_factory=dict)
    with_params: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        d: dict[str, Any] = {"name": self.name}
        if self.uses:
            d["uses"] = self.uses
        if self.run:
            d["run"] = self.run
        if self.env:
            d["env"] = self.env
        if self.with_params:
            d["with"] = self.with_params
        return d


class PipelineJob:
    def __init__(self, job_id: str, name: str, runs_on: str = "ubuntu-latest",
                 environment: str | None = None, needs: list[str] | None = None):
        self.job_id = job_id
        self.name = name
        self.runs_on = runs_on
        self.environment = environment
        self.needs = needs or []
        self.steps: list[PipelineStep] = []
        self.permissions: dict[str, str] = {}
        self.env: dict[str, str] = {}
        self.condition: str | None = None

    def add_step(self, step: PipelineStep) -> None:
        self.steps.append(step)

    def to_dict(self) -> dict:
        d: dict[str, Any] = {"name": self.name, "runs-on": self.runs_on}
        if self.permissions:
            d["permissions"] = self.permissions
        if self.needs:
            d["needs"] = self.needs
        if self.environment:
            d["environment"] = self.environment
        if self.env:
            d["env"] = self.env
        if self.condition:
            d["if"] = self.condition
        d["steps"] = [s.to_dict() for s in self.steps]
        return d


class GitHubActionsPipelineGenerator:
    def __init__(self, workflow_name: str = "Terraform CI/CD"):
        self.workflow_name = workflow_name
        self._triggers: dict[str, Any] = {}
        self._jobs: dict[str, PipelineJob] = {}
        self._environments: dict[str, EnvironmentConfig] = {}
        self._oidc: OIDCCredentials | None = None
        self._composite_actions: dict[str, dict] = {}

    # --- Trigger Configuration ---

    def add_trigger(self, event: TriggerEvent, config: dict | None = None) -> None:
        if event == TriggerEvent.PUSH:
            self._triggers["push"] = config or {"branches": ["main"]}
        elif event == TriggerEvent.PULL_REQUEST:
            self._triggers["pull_request"] = config or {"branches": ["main"]}
        elif event == TriggerEvent.WORKFLOW_DISPATCH:
            self._triggers["workflow_dispatch"] = config or {}
        elif event == TriggerEvent.SCHEDULE:
            if not config or "cron" not in config:
                raise ValueError("Schedule trigger requires 'cron' in config")
            self._triggers["schedule"] = [{"cron": config["cron"]}]

    def get_triggers(self) -> dict:
        return copy.deepcopy(self._triggers)

    # --- OIDC ---

    def configure_oidc(self, credentials: OIDCCredentials) -> list[str]:
        issues = credentials.validate()
        if issues:
            return issues
        self._oidc = credentials
        return []

    def get_oidc(self) -> OIDCCredentials | None:
        return self._oidc

    # --- Environment Management ---

    def add_environment(self, env: EnvironmentConfig) -> EnvironmentConfig:
        if env.name in self._environments:
            raise ValueError(f"Environment '{env.name}' already exists")
        self._environments[env.name] = env
        return env

    def get_environment(self, name: str) -> EnvironmentConfig:
        if name not in self._environments:
            raise KeyError(f"Environment '{name}' not found")
        return self._environments[name]

    def list_environments(self) -> list[EnvironmentConfig]:
        tier_order = {EnvironmentTier.DEV: 0, EnvironmentTier.STAGING: 1, EnvironmentTier.PROD: 2}
        return sorted(self._environments.values(), key=lambda e: tier_order[e.tier])

    def get_promotion_path(self) -> list[str]:
        return [e.name for e in self.list_environments()]

    # --- Job Management ---

    def add_job(self, job: PipelineJob) -> PipelineJob:
        if job.job_id in self._jobs:
            raise ValueError(f"Job '{job.job_id}' already exists")
        self._jobs[job.job_id] = job
        return job

    def get_job(self, job_id: str) -> PipelineJob:
        if job_id not in self._jobs:
            raise KeyError(f"Job '{job_id}' not found")
        return self._jobs[job_id]

    def list_jobs(self) -> list[PipelineJob]:
        return list(self._jobs.values())

    # --- Terraform Step Generators ---

    def create_terraform_init_step(self, workspace: str = "default") -> PipelineStep:
        return PipelineStep(
            name="Terraform Init",
            run=f"terraform init\nterraform workspace select {workspace} || terraform workspace new {workspace}",
        )

    def create_terraform_plan_step(self, var_file: str | None = None) -> PipelineStep:
        cmd = "terraform plan -out=tfplan -input=false"
        if var_file:
            cmd += f" -var-file={var_file}"
        return PipelineStep(name="Terraform Plan", run=cmd)

    def create_terraform_apply_step(self) -> PipelineStep:
        return PipelineStep(
            name="Terraform Apply",
            run="terraform apply -auto-approve tfplan",
        )

    def create_checkout_step(self) -> PipelineStep:
        return PipelineStep(name="Checkout", uses="actions/checkout@v4")

    def create_terraform_setup_step(self, version: str = "1.7.0") -> PipelineStep:
        return PipelineStep(
            name="Setup Terraform",
            uses="hashicorp/setup-terraform@v3",
            with_params={"terraform_version": version},
        )

    def create_azure_login_step(self) -> PipelineStep:
        if not self._oidc:
            raise RuntimeError("OIDC credentials not configured")
        return PipelineStep(
            name="Azure Login (OIDC)",
            uses="azure/login@v2",
            with_params={
                "client-id": "${{ secrets.AZURE_CLIENT_ID }}",
                "tenant-id": "${{ secrets.AZURE_TENANT_ID }}",
                "subscription-id": "${{ secrets.AZURE_SUBSCRIPTION_ID }}",
            },
        )

    # --- Composite Action Generation ---

    def create_composite_action(self, name: str, description: str,
                                 steps: list[PipelineStep],
                                 inputs: dict[str, dict] | None = None) -> dict:
        action = {
            "name": name,
            "description": description,
            "inputs": inputs or {},
            "runs": {
                "using": "composite",
                "steps": [s.to_dict() for s in steps],
            },
        }
        self._composite_actions[name] = action
        return action

    def get_composite_action(self, name: str) -> dict:
        if name not in self._composite_actions:
            raise KeyError(f"Composite action '{name}' not found")
        return self._composite_actions[name]

    def list_composite_actions(self) -> list[str]:
        return sorted(self._composite_actions.keys())

    # --- Full Pipeline Generation ---

    def generate_plan_apply_pipeline(self, environments: list[str] | None = None) -> None:
        """Generate a standard Terraform plan/apply pipeline for given environments."""
        envs = environments or [e.name for e in self.list_environments()]
        if not envs:
            raise RuntimeError("No environments configured")

        prev_job_id = None
        for env_name in envs:
            env = self.get_environment(env_name)

            # Plan job
            plan_id = f"plan-{env_name}"
            plan_job = PipelineJob(
                plan_id, f"Plan ({env_name})",
                environment=env_name,
                needs=[prev_job_id] if prev_job_id else [],
            )
            plan_job.permissions = {"id-token": "write", "contents": "read"}
            plan_job.add_step(self.create_checkout_step())
            plan_job.add_step(self.create_terraform_setup_step())
            if self._oidc:
                plan_job.add_step(self.create_azure_login_step())
            plan_job.add_step(self.create_terraform_init_step(env.terraform_workspace))
            plan_job.add_step(self.create_terraform_plan_step())
            self.add_job(plan_job)

            # Apply job
            apply_id = f"apply-{env_name}"
            apply_job = PipelineJob(
                apply_id, f"Apply ({env_name})",
                environment=env_name,
                needs=[plan_id],
            )
            apply_job.permissions = {"id-token": "write", "contents": "read"}
            if self._oidc:
                apply_job.add_step(self.create_azure_login_step())
            apply_job.add_step(self.create_checkout_step())
            apply_job.add_step(self.create_terraform_setup_step())
            apply_job.add_step(self.create_terraform_init_step(env.terraform_workspace))
            apply_job.add_step(self.create_terraform_apply_step())
            self.add_job(apply_job)

            prev_job_id = apply_id

    # --- Workflow YAML Export ---

    def generate_workflow(self) -> dict:
        workflow: dict[str, Any] = {"name": self.workflow_name}
        if self._triggers:
            workflow["on"] = copy.deepcopy(self._triggers)
        jobs = {}
        for job_id, job in self._jobs.items():
            jobs[job_id] = job.to_dict()
        workflow["jobs"] = jobs
        return workflow

    def export_summary(self) -> dict:
        return {
            "workflow_name": self.workflow_name,
            "triggers": list(self._triggers.keys()),
            "environments": [e.to_dict() for e in self.list_environments()],
            "jobs": [j.job_id for j in self.list_jobs()],
            "composite_actions": self.list_composite_actions(),
            "oidc_configured": self._oidc is not None,
        }
