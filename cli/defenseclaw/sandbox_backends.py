"""Sandbox backend selection and resolved runtime inputs."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class OpenShellPolicyArtifacts:
    """Resolved OpenShell policy artifact paths prepared by DefenseClaw."""

    rego_path: str
    data_path: str
    yaml_path: str | None = None


@dataclass(frozen=True)
class SandboxBackendInputs:
    """Resolved inputs shared by sandbox runtime backends."""

    backend: str
    backend_binary: str
    data_dir: str
    sandbox_home: str
    host_ip: str
    sandbox_ip: str
    host_networking: bool
    guardrail_enabled: bool
    api_port: int
    guardrail_port: int
    openclaw_port: int
    openclaw_binary: str
    policy: OpenShellPolicyArtifacts


def resolve_policy_artifacts(data_dir: str) -> OpenShellPolicyArtifacts:
    """Return the canonical OpenShell policy artifact paths under ``data_dir``."""

    return OpenShellPolicyArtifacts(
        rego_path=os.path.join(data_dir, "openshell-policy.rego"),
        data_path=os.path.join(data_dir, "openshell-policy.yaml"),
    )


def build_backend_inputs(
    cfg,
    *,
    data_dir: str,
    sandbox_home: str,
    host_ip: str,
    sandbox_ip: str,
    openclaw_binary: str,
) -> SandboxBackendInputs:
    """Resolve the backend-neutral runtime inputs for sandbox launchers."""

    return SandboxBackendInputs(
        backend=cfg.openshell.effective_backend(),
        backend_binary=cfg.openshell.effective_backend_binary(),
        data_dir=data_dir,
        sandbox_home=sandbox_home,
        host_ip=host_ip,
        sandbox_ip=sandbox_ip,
        host_networking=bool(cfg.openshell.host_networking),
        guardrail_enabled=bool(cfg.guardrail.enabled),
        api_port=int(cfg.gateway.api_port),
        guardrail_port=int(cfg.guardrail.port),
        openclaw_port=int(cfg.gateway.port),
        openclaw_binary=openclaw_binary,
        policy=resolve_policy_artifacts(data_dir),
    )
