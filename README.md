# opus2-azure-devops-poc

Azure DevOps Engineering POC demonstrating Terraform modular IaC management, GitHub Actions CI/CD pipeline generation, and Azure governance enforcement for cloud infrastructure.

## Modules

### 1. Terraform Module Manager (`src/terraform_module_manager.py`)
Manages reusable Terraform modules for Azure resource provisioning. Handles module registry, dependency resolution, workspace-based environment isolation, remote state configuration, and drift detection.

### 2. GitHub Actions Pipeline Generator (`src/github_actions_pipeline.py`)
Generates GitHub Actions workflow YAML for Terraform CI/CD pipelines. Supports plan/apply stages, environment approval gates, OIDC federated credential configuration, composite action generation, and multi-environment promotion.

### 3. Azure Governance Engine (`src/azure_governance.py`)
Enforces Azure governance policies including Azure Policy assignments, RBAC role definitions, management group hierarchies, resource tagging compliance, and resource lock management.

## Tech Stack
- Python 3.9+
- Terraform (HCL parsing and module management)
- GitHub Actions (YAML workflow generation)
- Azure Resource Manager (governance and policy enforcement)

## Setup

```bash
pip install -r requirements.txt
python -m pytest tests/ -v
```

## Structure

```
src/
  terraform_module_manager.py  - Terraform module registry and IaC management
  github_actions_pipeline.py   - GitHub Actions workflow generation
  azure_governance.py          - Azure Policy, RBAC, and compliance enforcement
tests/
  test_terraform_module_manager.py
  test_github_actions_pipeline.py
  test_azure_governance.py
config/
  default_modules.json         - Default Terraform module catalogue
  governance_policies.json     - Default Azure governance policy definitions
```
