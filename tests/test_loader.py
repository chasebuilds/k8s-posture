from __future__ import annotations

import json

from k8s_posture.loader import collect_files, load_paths, load_text, pod_views

MULTI = """\
# Source: demo-chart/templates/sa.yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: demo
---
# Source: demo-chart/templates/deploy.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
  namespace: shop
spec:
  template:
    metadata:
      labels: {app: demo}
    spec:
      containers:
      - name: app
        image: registry.example.com/demo:1.0
---
---
apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: ConfigMap
  metadata: {name: a}
- apiVersion: v1
  kind: Secret
  metadata: {name: b}
"""


def test_multi_document_helm_output_and_lists():
    r = load_text(MULTI, "chart.yaml", default_ns="fallback")
    assert [x.kind for x in r.resources] == ["ServiceAccount", "Deployment", "ConfigMap", "Secret"]
    assert r.resources[0].namespace == "fallback"
    assert r.resources[1].namespace == "shop"
    assert r.resources[1].line == 8  # first key of the second document
    assert r.resources[2].line == 26
    assert r.errors == []


def test_cluster_scoped_kinds_have_no_namespace():
    r = load_text("kind: ClusterRole\napiVersion: rbac.authorization.k8s.io/v1\nmetadata: {name: x}\n", "c.yaml")
    assert r.resources[0].namespace is None
    assert r.resources[0].ref == "ClusterRole/x"


def test_every_workload_kind_unwraps():
    spec = {"containers": [{"name": "c", "image": "registry.example.com/x:1"}]}
    tmpl = {"metadata": {"labels": {"a": "b"}}, "spec": spec}
    docs = [
        {"kind": "Pod", "metadata": {"name": "p"}, "spec": spec},
        {"kind": "Deployment", "metadata": {"name": "d"}, "spec": {"template": tmpl}},
        {"kind": "StatefulSet", "metadata": {"name": "s"}, "spec": {"template": tmpl}},
        {"kind": "DaemonSet", "metadata": {"name": "ds"}, "spec": {"template": tmpl}},
        {"kind": "ReplicaSet", "metadata": {"name": "rs"}, "spec": {"template": tmpl}},
        {"kind": "Job", "metadata": {"name": "j"}, "spec": {"template": tmpl}},
        {"kind": "CronJob", "metadata": {"name": "cj"}, "spec": {"jobTemplate": {"spec": {"template": tmpl}}}},
        {"kind": "ConfigMap", "metadata": {"name": "not-a-workload"}},
    ]
    r = load_text("\n---\n".join(json.dumps(d) for d in docs), "w.yaml")
    views = pod_views(r.resources)
    assert [v.resource.kind for v in views] == ["Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job",
                                                "CronJob"]
    cron = views[-1]
    assert cron.spec_path == "spec.jobTemplate.spec.template.spec"
    assert cron.labels == {"a": "b"}


def test_json_file_gets_line_numbers(tmp_path):
    doc = {"apiVersion": "v1", "kind": "List", "items": [
        {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "s1"}},
        {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "s2"}}]}
    f = tmp_path / "svc.json"
    f.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    r = load_paths([f])
    assert [x.name for x in r.resources] == ["s1", "s2"]
    assert r.resources[1].line > r.resources[0].line > 1


def test_parse_errors_are_reported_not_raised(tmp_path):
    (tmp_path / "bad.yaml").write_text("kind: Pod\nmetadata: [unclosed\n", encoding="utf-8")
    (tmp_path / "nokind.yaml").write_text("foo: bar\n", encoding="utf-8")
    r = load_paths([tmp_path])
    msgs = {e.file.rsplit("/", 1)[-1]: e.message for e in r.errors}
    assert "YAML parse error" in msgs["bad.yaml"]
    assert "no kind" in msgs["nokind.yaml"]


def test_collect_files_sorted_relative_and_posix(tmp_path):
    (tmp_path / "b").mkdir()
    (tmp_path / "a").mkdir()
    for p in ["b/z.yaml", "a/y.yml", "a/x.json", "b/readme.txt"]:
        (tmp_path / p).write_text("{}", encoding="utf-8")
    files = collect_files([tmp_path])
    names = [d for _, d in files]
    assert names == sorted(names)
    assert len(names) == 3
    for d in names:
        assert "\\" not in d
        assert not d.startswith("/") and ":" not in d
        assert str(tmp_path) not in d
