from __future__ import annotations

import copy

import pytest
import yaml

from k8s_posture.audit import Report, audit_load
from k8s_posture.loader import LoadResult, load_text, pod_views

DIGEST = "registry.example.com/apps/demo@sha256:" + "a" * 64

# A pod that meets every baseline and restricted control.
RESTRICTED_POD = {
    "apiVersion": "v1",
    "kind": "Pod",
    "metadata": {"name": "demo", "namespace": "apps", "labels": {"app": "demo"}},
    "spec": {
        "automountServiceAccountToken": False,
        "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [{
            "name": "app",
            "image": DIGEST,
            "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
            "resources": {"requests": {"cpu": "10m", "memory": "16Mi"}, "limits": {"cpu": "100m", "memory": "64Mi"}},
            "ports": [{"name": "http", "containerPort": 8080}],
        }],
        "volumes": [{"name": "tmp", "emptyDir": {}}],
    },
}


def restricted_pod() -> dict:
    return copy.deepcopy(RESTRICTED_POD)


def load_docs(*docs: dict | str, name: str = "test.yaml") -> LoadResult:
    text = "\n---\n".join(d if isinstance(d, str) else yaml.safe_dump(d, sort_keys=False) for d in docs)
    return load_text(text, name)


def audit_docs(*docs: dict | str) -> Report:
    return audit_load(load_docs(*docs))


def one_view(doc: dict):
    views = pod_views(load_docs(doc).resources)
    assert len(views) == 1
    return views[0]


@pytest.fixture
def pod() -> dict:
    return restricted_pod()
