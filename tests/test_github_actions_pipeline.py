"""Tests for GitHub Actions Pipeline Generator."""
import pytest
import sys, os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.github_actions_pipeline import (
    GitHubActionsPipelineGenerator, TriggerEvent, EnvironmentTier,
    EnvironmentConfig, OIDCCredentials, PipelineStep, PipelineJob,
)


@pytest.fixture
def generator():
    return GitHubActionsPipelineGenerator()


@pytest.fixture
def oidc_creds():
    return OIDCCredentials(
        client_id="12345678-1234-1234-1234-123456789012",
        tenant_id="abcdefab-abcd-abcd-abcd-abcdefabcdef",
        subscription_id="99999999-9999-9999-9999-999999999999",
    )


@pytest.fixture
def dev_env():
    return EnvironmentConfig(name="dev", tier=EnvironmentTier.DEV)


@pytest.fixture
def prod_env():
    return EnvironmentConfig(
        name="production", tier=EnvironmentTier.PROD,
        reviewers=["team-lead"], protection_rules=["require-review"],
    )


# --- Trigger Configuration ---

class TestTriggers:
    def test_add_push_trigger(self, generator):
        generator.add_trigger(TriggerEvent.PUSH)
        triggers = generator.get_triggers()
        assert "push" in triggers

    def test_add_pr_trigger(self, generator):
        generator.add_trigger(TriggerEvent.PULL_REQUEST, {"branches": ["main", "develop"]})
        triggers = generator.get_triggers()
        assert triggers["pull_request"]["branches"] == ["main", "develop"]

    def test_add_schedule_trigger(self, generator):
        generator.add_trigger(TriggerEvent.SCHEDULE, {"cron": "0 6 * * 1"})
        triggers = generator.get_triggers()
        assert triggers["schedule"][0]["cron"] == "0 6 * * 1"

    def test_schedule_without_cron_raises(self, generator):
        with pytest.raises(ValueError, match="cron"):
            generator.add_trigger(TriggerEvent.SCHEDULE, {})

    def test_workflow_dispatch_trigger(self, generator):
        generator.add_trigger(TriggerEvent.WORKFLOW_DISPATCH)
        assert "workflow_dispatch" in generator.get_triggers()


# --- OIDC ---

class TestOIDC:
    def test_valid_oidc(self, generator, oidc_creds):
        issues = generator.configure_oidc(oidc_creds)
        assert issues == []
        assert generator.get_oidc() is not None

    def test_invalid_oidc(self, generator):
        bad = OIDCCredentials("bad", "bad", "bad")
        issues = generator.configure_oidc(bad)
        assert len(issues) == 3

    def test_oidc_env_block(self, oidc_creds):
        env = oidc_creds.to_env_block()
        assert "ARM_CLIENT_ID" in env

    def test_oidc_to_dict(self, oidc_creds):
        d = oidc_creds.to_dict()
        assert d["client_id"] == "12345678-1234-1234-1234-123456789012"


# --- Environment ---

class TestEnvironments:
    def test_add_environment(self, generator, dev_env):
        result = generator.add_environment(dev_env)
        assert result.name == "dev"

    def test_add_duplicate_environment_raises(self, generator, dev_env):
        generator.add_environment(dev_env)
        with pytest.raises(ValueError, match="already exists"):
            generator.add_environment(dev_env)

    def test_prod_auto_requires_approval(self, prod_env):
        assert prod_env.requires_approval is True

    def test_default_terraform_workspace(self, dev_env):
        assert dev_env.terraform_workspace == "dev"

    def test_promotion_path(self, generator):
        generator.add_environment(EnvironmentConfig(name="prod", tier=EnvironmentTier.PROD))
        generator.add_environment(EnvironmentConfig(name="dev", tier=EnvironmentTier.DEV))
        generator.add_environment(EnvironmentConfig(name="staging", tier=EnvironmentTier.STAGING))
        path = generator.get_promotion_path()
        assert path == ["dev", "staging", "prod"]

    def test_environment_to_dict(self, prod_env):
        d = prod_env.to_dict()
        assert d["tier"] == "prod"
        assert d["requires_approval"] is True


# --- Jobs ---

class TestJobs:
    def test_add_job(self, generator):
        job = PipelineJob("build", "Build")
        generator.add_job(job)
        assert generator.get_job("build").name == "Build"

    def test_add_duplicate_job_raises(self, generator):
        generator.add_job(PipelineJob("build", "Build"))
        with pytest.raises(ValueError, match="already exists"):
            generator.add_job(PipelineJob("build", "Build 2"))

    def test_job_with_steps(self):
        job = PipelineJob("test", "Test")
        step = PipelineStep(name="Run tests", run="pytest")
        job.add_step(step)
        d = job.to_dict()
        assert len(d["steps"]) == 1

    def test_job_with_needs_and_env(self):
        job = PipelineJob("deploy", "Deploy", environment="prod", needs=["build"])
        d = job.to_dict()
        assert d["needs"] == ["build"]
        assert d["environment"] == "prod"


# --- Step Generators ---

class TestStepGenerators:
    def test_checkout_step(self, generator):
        step = generator.create_checkout_step()
        assert step.uses == "actions/checkout@v4"

    def test_terraform_setup_step(self, generator):
        step = generator.create_terraform_setup_step("1.8.0")
        assert step.with_params["terraform_version"] == "1.8.0"

    def test_terraform_init_step(self, generator):
        step = generator.create_terraform_init_step("staging")
        assert "staging" in step.run

    def test_terraform_plan_step_with_var_file(self, generator):
        step = generator.create_terraform_plan_step(var_file="dev.tfvars")
        assert "-var-file=dev.tfvars" in step.run

    def test_terraform_apply_step(self, generator):
        step = generator.create_terraform_apply_step()
        assert "-auto-approve" in step.run

    def test_azure_login_requires_oidc(self, generator):
        with pytest.raises(RuntimeError, match="not configured"):
            generator.create_azure_login_step()

    def test_azure_login_with_oidc(self, generator, oidc_creds):
        generator.configure_oidc(oidc_creds)
        step = generator.create_azure_login_step()
        assert step.uses == "azure/login@v2"


# --- Composite Actions ---

class TestCompositeActions:
    def test_create_composite_action(self, generator):
        steps = [PipelineStep(name="Init", run="terraform init")]
        action = generator.create_composite_action("tf-init", "Initialize Terraform", steps)
        assert action["name"] == "tf-init"
        assert action["runs"]["using"] == "composite"

    def test_get_nonexistent_composite_raises(self, generator):
        with pytest.raises(KeyError, match="not found"):
            generator.get_composite_action("missing")

    def test_list_composite_actions(self, generator):
        generator.create_composite_action("a-action", "A", [PipelineStep(name="x", run="x")])
        generator.create_composite_action("b-action", "B", [PipelineStep(name="y", run="y")])
        assert generator.list_composite_actions() == ["a-action", "b-action"]


# --- Full Pipeline Generation ---

class TestPipelineGeneration:
    def test_generate_plan_apply_pipeline(self, generator, oidc_creds):
        generator.configure_oidc(oidc_creds)
        generator.add_environment(EnvironmentConfig(name="dev", tier=EnvironmentTier.DEV))
        generator.add_environment(EnvironmentConfig(name="prod", tier=EnvironmentTier.PROD))
        generator.generate_plan_apply_pipeline()
        jobs = generator.list_jobs()
        assert len(jobs) == 4  # plan-dev, apply-dev, plan-prod, apply-prod

    def test_generate_pipeline_no_envs_raises(self, generator):
        with pytest.raises(RuntimeError, match="No environments"):
            generator.generate_plan_apply_pipeline()

    def test_workflow_export(self, generator):
        generator.add_trigger(TriggerEvent.PUSH)
        job = PipelineJob("build", "Build")
        job.add_step(PipelineStep(name="Checkout", uses="actions/checkout@v4"))
        generator.add_job(job)
        wf = generator.generate_workflow()
        assert wf["name"] == "Terraform CI/CD"
        assert "push" in wf["on"]
        assert "build" in wf["jobs"]

    def test_export_summary(self, generator, oidc_creds):
        generator.configure_oidc(oidc_creds)
        generator.add_trigger(TriggerEvent.PUSH)
        summary = generator.export_summary()
        assert summary["oidc_configured"] is True
        assert "push" in summary["triggers"]
