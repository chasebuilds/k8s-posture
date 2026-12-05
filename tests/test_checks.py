from __future__ import annotations

from k8s_posture.checks import split_image

from .conftest import audit_docs, restricted_pod


def rule_keys(report) -> set[tuple[str, str]]:
    return {(f.rule_id, f.detail) for f in report.findings}


def test_split_image_handles_registry_ports_and_digests():
    assert split_image("registry.example.com:5000/a/b") == ("registry.example.com:5000/a/b", None, None)
    assert split_image("registry.example.com:5000/a/b:1.2") == ("registry.example.com:5000/a/b", "1.2", None)
    assert split_image("r.example.com/a@sha256:ab") == ("r.example.com/a", None, "sha256:ab")
    assert split_image("r.example.com/a:1@sha256:ab") == ("r.example.com/a", "1", "sha256:ab")


def test_hardened_pod_has_no_findings():
    assert audit_docs(restricted_pod()).findings == []


def test_image_rules():
    p = restricted_pod()
    p["spec"]["containers"][0]["image"] = "registry.example.com/apps/demo:latest"
    p["spec"]["initContainers"] = [dict(p["spec"]["containers"][0], name="init",
                                        image="registry.example.com/apps/demo:2.1")]
    keys = rule_keys(audit_docs(p))
    assert ("IMG-LATEST", "app") in keys and ("IMG-NO-DIGEST", "app") in keys
    assert ("IMG-NO-DIGEST", "init") in keys and ("IMG-LATEST", "init") not in keys


def test_resource_rules():
    p = restricted_pod()
    del p["spec"]["containers"][0]["resources"]["requests"]
    p["spec"]["containers"][0]["resources"]["limits"].pop("cpu")
    keys = rule_keys(audit_docs(p))
    assert ("RES-MISSING-REQUESTS", "app") in keys and ("RES-MISSING-LIMITS", "app") in keys


def test_hostpath_rule_names_volume():
    p = restricted_pod()
    p["spec"]["volumes"].append({"name": "docker", "hostPath": {"path": "/var/run/docker.sock"}})
    f = [f for f in audit_docs(p).findings if f.rule_id == "VOL-HOSTPATH"][0]
    assert f.detail == "docker" and "/var/run/docker.sock" in f.message


def test_automount_defaults():
    p = restricted_pod()
    del p["spec"]["automountServiceAccountToken"]
    p["spec"]["serviceAccountName"] = "runner"
    sa_false = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "runner", "namespace": "apps"},
                "automountServiceAccountToken": False}
    sa_silent = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "runner", "namespace": "apps"}}
    assert "SA-AUTOMOUNT" in {f.rule_id for f in audit_docs(p).findings}  # SA not in inputs: default applies
    assert "SA-AUTOMOUNT" in {f.rule_id for f in audit_docs(p, sa_silent).findings}
    assert "SA-AUTOMOUNT" not in {f.rule_id for f in audit_docs(p, sa_false).findings}
    p["spec"]["automountServiceAccountToken"] = True  # pod overrides the ServiceAccount
    assert "SA-AUTOMOUNT" in {f.rule_id for f in audit_docs(p, sa_false).findings}


def test_secret_env_literal_reports_name_never_value():
    p = restricted_pod()
    p["spec"]["containers"][0]["env"] = [
        {"name": "DB_PASSWORD", "value": "zz-synthetic-value-41"},
        {"name": "API_TOKEN", "valueFrom": {"secretKeyRef": {"name": "s", "key": "k"}}},
        {"name": "TOKEN_TTL", "value": "300"},
        {"name": "LOG_LEVEL", "value": "debug"},
    ]
    report = audit_docs(p)
    hits = [f for f in report.findings if f.rule_id == "SECRET-ENV-LITERAL"]
    assert [f.detail for f in hits] == ["app/DB_PASSWORD"]
    from k8s_posture.html_report import render_html
    from k8s_posture.output import render_json, render_sarif, render_text
    for render in (render_text, render_json, render_sarif, render_html):
        assert "zz-synthetic-value-41" not in render(report, report.findings)


def test_service_and_ingress_exposure():
    svc = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "edge", "namespace": "apps"},
           "spec": {"type": "LoadBalancer", "ports": [{"port": 443}]}}
    internal = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "int", "namespace": "apps"},
                "spec": {"ports": [{"port": 80}]}}
    ing_plain = {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress",
                 "metadata": {"name": "a", "namespace": "apps"},
                 "spec": {"rules": [{"host": "shop.example.com"}]}}
    ing_partial = {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress",
                   "metadata": {"name": "b", "namespace": "apps"},
                   "spec": {"tls": [{"hosts": ["a.example.com"]}],
                            "rules": [{"host": "a.example.com"}, {"host": "b.example.com"}]}}
    ing_ok = {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress", "metadata": {"name": "c", "namespace": "apps"},
              "spec": {"tls": [{"hosts": ["a.example.com"]}], "rules": [{"host": "a.example.com"}]}}
    report = audit_docs(svc, internal, ing_plain, ing_partial, ing_ok)
    got = {(f.rule_id, f.resource) for f in report.findings}
    assert got == {("SVC-EXPOSED", "Service/apps/edge"), ("INGRESS-NO-TLS", "Ingress/apps/a"),
                   ("INGRESS-NO-TLS", "Ingress/apps/b")}
    partial = [f for f in report.findings if f.resource == "Ingress/apps/b"][0]
    assert "b.example.com" in partial.message and "a.example.com" not in partial.message
