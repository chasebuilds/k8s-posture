"""Run every analyzer over a set of manifests and collect one Report."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from . import PSS_DOCS_VERSION, __version__
from .checks import (
    automount_findings,
    hostpath_findings,
    image_findings,
    ingress_findings,
    resource_findings,
    secret_env_findings,
    service_findings,
)
from .findings import SEVERITY_RANK, Finding, sort_findings
from .loader import LoadResult, load_paths, pod_views
from .netpol import NetModel, describe_policy
from .pss import PodResult, evaluate_pod
from .pss import findings_for as pss_findings
from .rbac import RbacModel


@dataclass
class Report:
    load: LoadResult
    findings: list[Finding]
    pods: list[PodResult]
    rbac: RbacModel
    net: NetModel
    kinds: dict[str, int] = field(default_factory=dict)

    def counts(self) -> dict[str, int]:
        out = {s: 0 for s in ("critical", "high", "medium", "low")}
        for f in self.findings:
            out[f.severity] += 1
        return out

    def levels(self) -> dict[str, int]:
        out = {"restricted": 0, "baseline": 0, "privileged": 0}
        for p in self.pods:
            out[p.level] += 1
        return out

    def filtered(self, min_severity: str) -> list[Finding]:
        floor = SEVERITY_RANK[min_severity]
        return [f for f in self.findings if SEVERITY_RANK[f.severity] >= floor]

    def to_dict(self) -> dict:
        return {
            "tool": {"name": "k8s-posture", "version": __version__, "pss_version": PSS_DOCS_VERSION},
            "inputs": {"files": self.load.files, "resources": len(self.load.resources), "kinds": self.kinds},
            "load_errors": [{"file": e.file, "line": e.line, "message": e.message} for e in self.load.errors],
            "summary": {"severity": self.counts(), "pss_levels": self.levels(), "findings": len(self.findings)},
            "findings": [f.to_dict() for f in self.findings],
            "pods": [p.to_dict() for p in self.pods],
            "rbac": self.rbac.to_dict(),
            "network": {
                "policies": [describe_policy(p) for p in self.net.policies],
                "matrix": self.net.matrix(),
            },
        }


def audit_load(load: LoadResult) -> Report:
    resources = load.resources
    views = pod_views(resources)
    service_accounts = {(r.namespace or "default", r.name): r for r in resources if r.kind == "ServiceAccount"}
    findings: list[Finding] = []
    pods = []
    for pv in views:
        result = evaluate_pod(pv)
        pods.append(result)
        findings += pss_findings(result)
        findings += image_findings(pv)
        findings += resource_findings(pv)
        findings += hostpath_findings(pv)
        findings += automount_findings(pv, service_accounts)
        findings += secret_env_findings(pv)
    for res in resources:
        if res.kind == "Service":
            findings += service_findings(res)
        elif res.kind == "Ingress":
            findings += ingress_findings(res)
    rbac = RbacModel(resources, views)
    findings += rbac.findings()
    net = NetModel(resources, views)
    kinds: dict[str, int] = {}
    for r in resources:
        kinds[r.kind] = kinds.get(r.kind, 0) + 1
    return Report(load, sort_findings(findings), pods, rbac, net, dict(sorted(kinds.items())))


def audit_paths(inputs: list[str | Path], default_namespace: str = "default") -> Report:
    return audit_load(load_paths(inputs, default_namespace))
