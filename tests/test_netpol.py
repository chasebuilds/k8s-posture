from __future__ import annotations

import pytest

from k8s_posture import conformance
from k8s_posture.loader import pod_views
from k8s_posture.netpol import NetModel

from .conftest import load_docs


def pod(ns, name, labels, ports=((None, 80),)):
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": ns, "labels": labels},
            "spec": {"containers": [{"name": "c", "image": "registry.example.com/x:1",
                                     "ports": [{"containerPort": p, **({"name": n} if n else {})} for n, p in ports]}]}}


def policy(ns, name, spec):
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": name, "namespace": ns},
            "spec": spec}


def net(*docs) -> NetModel:
    res = load_docs(*docs).resources
    return NetModel(res, pod_views(res))


def allowed(m: NetModel, a: str, b: str, port: int, proto: str = "TCP") -> bool:
    return m.check(m.find(a), m.find(b), port, proto).allowed


def test_no_policy_is_default_allow():
    m = net(pod("a", "x", {"app": "x"}), pod("b", "y", {"app": "y"}))
    v = m.check(m.find("a/x"), m.find("b/y"), 80)
    assert v.allowed and "default allow" in v.ingress_reason


def test_default_deny_ingress_blocks_and_names_the_policy():
    m = net(pod("a", "x", {"app": "x"}), pod("b", "y", {"app": "y"}),
            policy("b", "deny", {"podSelector": {}, "policyTypes": ["Ingress"]}))
    v = m.check(m.find("a/x"), m.find("b/y"), 80)
    assert not v.allowed and not v.ingress_ok and v.egress_ok
    assert v.ingress_policies == ["b/deny"]
    assert allowed(m, "b/y", "a/x", 80)  # egress from b is untouched


def test_ipblock_except():
    m = net(pod("a", "db", {"role": "db"}),
            policy("a", "ip", {"podSelector": {}, "ingress": [{"from": [{"ipBlock": {
                "cidr": "10.20.0.0/16", "except": ["10.20.5.0/24", "10.20.6.0/24"]}}]}]}))
    assert allowed(m, "10.20.4.9", "a/db", 80)
    assert not allowed(m, "10.20.5.9", "a/db", 80)
    assert not allowed(m, "10.20.6.1", "a/db", 80)
    assert not allowed(m, "10.21.0.1", "a/db", 80)


def test_ipblock_ipv6_and_pods_never_match_ipblock():
    m = net(pod("a", "db", {"role": "db"}), pod("a", "web", {"role": "web"}),
            policy("a", "ip", {"podSelector": {"matchLabels": {"role": "db"}},
                               "ingress": [{"from": [{"ipBlock": {"cidr": "2001:db8::/32"}}]}]}))
    assert allowed(m, "2001:db8::5", "a/db", 80)
    assert not allowed(m, "10.0.0.1", "a/db", 80)
    assert not allowed(m, "a/web", "a/db", 80)


def test_named_port_resolves_on_destination():
    m = net(pod("a", "db", {"role": "db"}, ports=(("pg", 5432),)), pod("a", "web", {"role": "web"}),
            policy("a", "named", {"podSelector": {"matchLabels": {"role": "db"}},
                                  "ingress": [{"ports": [{"port": "pg"}]}]}))
    assert allowed(m, "a/web", "a/db", 5432)
    assert not allowed(m, "a/web", "a/db", 5433)


def test_egress_and_ingress_both_required():
    m = net(pod("a", "x", {"app": "x"}), pod("b", "y", {"app": "y"}),
            policy("a", "eg", {"podSelector": {}, "policyTypes": ["Egress"],
                               "egress": [{"to": [{"namespaceSelector": {"matchLabels": {
                                   "kubernetes.io/metadata.name": "b"}}}]}]}),
            policy("b", "in", {"podSelector": {}, "ingress": [{"from": [{"namespaceSelector": {}}],
                                                               "ports": [{"port": 443}]}]}))
    assert allowed(m, "a/x", "b/y", 443)
    v = m.check(m.find("a/x"), m.find("b/y"), 80)
    assert v.egress_ok and not v.ingress_ok


def test_ambiguous_and_missing_names():
    m = net(pod("a", "x", {"app": "x"}),
            {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "x", "namespace": "a"},
             "spec": {"template": {"metadata": {"labels": {"app": "x"}}, "spec": pod("a", "x", {})["spec"]}}})
    with pytest.raises(KeyError):
        m.find("a/x")
    assert m.find("a/Deployment/x").ref == "Deployment/a/x"
    with pytest.raises(KeyError):
        m.find("a/nope")


def test_matrix_counts_pairs():
    m = net(pod("a", "x", {"app": "x"}), pod("a", "z", {"app": "z"}), pod("b", "y", {"app": "y"}),
            policy("b", "deny", {"podSelector": {}, "policyTypes": ["Ingress"]}))
    mx = m.matrix()
    assert mx["cells"]["a"]["b"] == {"pairs": 2, "reachable": 0}
    assert mx["cells"]["a"]["a"] == {"pairs": 2, "reachable": 2}
    assert mx["isolation"]["b/y"] == {"ingress": True, "egress": False}


@pytest.mark.parametrize("case", conformance.CASES, ids=lambda c: f"{c.scenario}:{c.src}->{c.dst}:{c.port}")
def test_documented_examples_conformance(case):
    m = conformance.build(case.scenario)
    v = m.check(m.find(case.src), m.find(case.dst), case.port, case.protocol)
    assert v.allowed == case.expect, (case.claim, v.explain())
