from __future__ import annotations

import pytest

from k8s_posture.loader import pod_views
from k8s_posture.rbac import RbacModel, Subject, parse_subject

from .conftest import load_docs

RBAC = "rbac.authorization.k8s.io/v1"


def role(kind, name, rules=None, ns=None, labels=None, aggregate=None):
    md = {"name": name}
    if ns:
        md["namespace"] = ns
    if labels:
        md["labels"] = labels
    doc = {"apiVersion": RBAC, "kind": kind, "metadata": md}
    if aggregate is not None:
        doc["aggregationRule"] = {"clusterRoleSelectors": aggregate}
    if rules is not None:
        doc["rules"] = rules
    return doc


def binding(kind, name, role_kind, role_name, subjects, ns=None):
    md = {"name": name}
    if ns:
        md["namespace"] = ns
    return {"apiVersion": RBAC, "kind": kind, "metadata": md,
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": role_kind, "name": role_name},
            "subjects": subjects}


def sa(name, ns):
    return {"kind": "ServiceAccount", "name": name, "namespace": ns}


def user(name):
    return {"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": name}


def model(*docs) -> RbacModel:
    res = load_docs(*docs).resources
    return RbacModel(res, pod_views(res))


def caps(m: RbacModel, subject: str) -> dict[str, str]:
    return {c.rule_id: c.scope for c in m.capabilities(parse_subject(subject))}


def test_parse_subject_forms():
    assert parse_subject("sa:ns1/bot") == Subject("ServiceAccount", "bot", "ns1")
    assert parse_subject("system:serviceaccount:ns1:bot") == Subject("ServiceAccount", "bot", "ns1")
    assert parse_subject("user:dev-1").id == "User:dev-1"
    assert parse_subject("Group:ops").id == "Group:ops"
    with pytest.raises(ValueError):
        parse_subject("bot")


def test_aggregated_clusterrole_collects_labelled_rules_and_ignores_hand_written_rules():
    label = {"rbac.example.com/aggregate-to-mon": "true"}
    m = model(
        role("ClusterRole", "monitoring", rules=[{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}],
             aggregate=[{"matchLabels": label}]),
        role("ClusterRole", "monitoring-secrets", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}],
             labels=label),
        role("ClusterRole", "unrelated", [{"apiGroups": [""], "resources": ["nodes/proxy"], "verbs": ["get"]}]),
        binding("ClusterRoleBinding", "mon", "ClusterRole", "monitoring", [user("watcher")]),
    )
    assert caps(m, "user:watcher") == {"RBAC-SECRETS-READ": "*"}
    agg = m.roles[("", "monitoring")]
    assert agg.aggregated_from == ["monitoring-secrets"]
    assert len(agg.rules) == 1  # the hand-written pods rule is overwritten by the control plane
    assert any("overwrites" in n for n in m.notes)
    grant = m.grants_for(parse_subject("user:watcher"))[0]
    assert "aggregated from ClusterRole monitoring-secrets" in grant.explain()


def test_nested_aggregation_reaches_fixed_point():
    m = model(
        role("ClusterRole", "top", aggregate=[{"matchLabels": {"agg": "top"}}]),
        role("ClusterRole", "middle", aggregate=[{"matchLabels": {"agg": "middle"}}], labels={"agg": "top"}),
        role("ClusterRole", "leaf", [{"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"]}],
             labels={"agg": "middle"}),
        binding("ClusterRoleBinding", "b", "ClusterRole", "top", [user("u1")]),
    )
    assert "RBAC-TOKEN-REQUEST" in caps(m, "user:u1")


def test_match_expressions_in_aggregation_selector():
    m = model(
        role("ClusterRole", "agg", aggregate=[{"matchExpressions": [{"key": "tier", "operator": "In",
                                                                    "values": ["a", "b"]}]}]),
        role("ClusterRole", "piece", [{"apiGroups": [""], "resources": ["persistentvolumes"], "verbs": ["create"]}],
             labels={"tier": "b"}),
        binding("ClusterRoleBinding", "b", "ClusterRole", "agg", [user("u2")]),
    )
    assert caps(m, "user:u2") == {"RBAC-PV-CREATE": "*"}


def test_wildcard_verbs_and_resources_resolve_to_every_capability():
    m = model(role("ClusterRole", "all", [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]),
              binding("ClusterRoleBinding", "all", "ClusterRole", "all", [user("root-ish")]))
    got = caps(m, "user:root-ish")
    for rule in ["RBAC-WILDCARD", "RBAC-SECRETS-READ", "RBAC-CREATE-PODS", "RBAC-ESCALATE", "RBAC-BIND",
                 "RBAC-IMPERSONATE", "RBAC-NODES-PROXY", "RBAC-CSR-APPROVE", "RBAC-TOKEN-REQUEST", "RBAC-PV-CREATE",
                 "RBAC-WEBHOOK-CONTROL", "RBAC-NAMESPACE-PATCH"]:
        assert got.get(rule) == "*", rule
    assert m.terminal(parse_subject("user:root-ish")).rule_id == "RBAC-WILDCARD"


def test_wildcard_verb_on_one_resource():
    m = model(role("Role", "sec", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["*"]}], ns="a"),
              binding("RoleBinding", "sec", "Role", "sec", [user("u3")], ns="a"))
    assert caps(m, "user:u3") == {"RBAC-SECRETS-READ": "a"}


def test_namespaced_binding_cannot_grant_cluster_scoped_resources():
    m = model(role("ClusterRole", "nodes", [{"apiGroups": [""], "resources": ["nodes/proxy"], "verbs": ["get"]}]),
              binding("RoleBinding", "nodes", "ClusterRole", "nodes", [user("u4")], ns="a"))
    assert "RBAC-NODES-PROXY" not in caps(m, "user:u4")


def test_subresource_wildcard_matches_nodes_proxy():
    m = model(role("ClusterRole", "px", [{"apiGroups": [""], "resources": ["*/proxy"], "verbs": ["get"]}]),
              binding("ClusterRoleBinding", "px", "ClusterRole", "px", [user("u5")]))
    assert caps(m, "user:u5") == {"RBAC-NODES-PROXY": "*"}


def test_csr_needs_create_and_approval():
    approve_only = model(
        role("ClusterRole", "ap", [{"apiGroups": ["certificates.k8s.io"],
                                    "resources": ["certificatesigningrequests/approval"], "verbs": ["update"]}]),
        binding("ClusterRoleBinding", "ap", "ClusterRole", "ap", [user("u6")]))
    assert "RBAC-CSR-APPROVE" not in caps(approve_only, "user:u6")
    both = model(
        role("ClusterRole", "ap", [
            {"apiGroups": ["certificates.k8s.io"], "resources": ["certificatesigningrequests/approval"],
             "verbs": ["update"]},
            {"apiGroups": ["certificates.k8s.io"], "resources": ["certificatesigningrequests"], "verbs": ["create"]}]),
        binding("ClusterRoleBinding", "ap", "ClusterRole", "ap", [user("u6")]))
    assert "RBAC-CSR-APPROVE" in caps(both, "user:u6")


def test_service_account_inherits_group_bindings():
    m = model(role("ClusterRole", "sec", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}]),
              binding("ClusterRoleBinding", "sec", "ClusterRole", "sec",
                      [{"kind": "Group", "name": "system:serviceaccounts:apps"}]),
              {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "bot", "namespace": "apps"}})
    assert caps(m, "sa:apps/bot") == {"RBAC-SECRETS-READ": "*"}
    assert caps(m, "sa:other/bot") == {}


def test_escalation_path_via_pod_creation_is_explained():
    m = model(
        role("Role", "deployer", [{"apiGroups": ["batch"], "resources": ["cronjobs"], "verbs": ["create"]}], ns="ci"),
        binding("RoleBinding", "deployer", "Role", "deployer", [sa("runner", "ci")], ns="ci"),
        role("ClusterRole", "node-debug", [{"apiGroups": [""], "resources": ["nodes/proxy"], "verbs": ["get"]}]),
        binding("ClusterRoleBinding", "nd", "ClusterRole", "node-debug", [sa("agent", "ci")]),
    )
    paths = m.escalation_paths(parse_subject("sa:ci/runner"))
    assert len(paths) == 1
    p = paths[0]
    assert [h.target.id for h in p.hops] == ["ServiceAccount:ci/agent"]
    assert p.terminal.rule_id == "RBAC-NODES-PROXY"
    text = "\n".join(p.explain())
    assert "can create a pod that runs as ServiceAccount:ci/agent" in text
    assert "nodes/proxy" in text
    # The terminal subject itself gets no path finding.
    assert m.escalation_paths(parse_subject("sa:ci/agent")) == []


def test_two_hop_path_through_impersonation_and_token_request():
    m = model(
        role("Role", "imp", [{"apiGroups": [""], "resources": ["serviceaccounts"], "verbs": ["impersonate"],
                              "resourceNames": ["minter"]}], ns="t"),
        binding("RoleBinding", "imp", "Role", "imp", [user("helper")], ns="t"),
        role("Role", "tok", [{"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"]}], ns="k"),
        binding("RoleBinding", "tok", "Role", "tok", [sa("minter", "t")], ns="k"),
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "boss", "namespace": "k"}},
        role("ClusterRole", "hooks", [{"apiGroups": ["admissionregistration.k8s.io"],
                                       "resources": ["validatingwebhookconfigurations"], "verbs": ["patch"]}]),
        binding("ClusterRoleBinding", "hooks", "ClusterRole", "hooks", [sa("boss", "k")]),
    )
    paths = m.escalation_paths(parse_subject("user:helper"))
    assert [[h.target.id for h in p.hops] for p in paths] == [["ServiceAccount:t/minter", "ServiceAccount:k/boss"]]
    assert paths[0].terminal.rule_id == "RBAC-WEBHOOK-CONTROL"


def test_named_bind_delegation_is_not_flagged():
    # The role-grantor pattern from the RBAC docs: bind limited by resourceNames.
    m = model(role("ClusterRole", "grantor", [
        {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["rolebindings"], "verbs": ["create"]},
        {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterroles"], "verbs": ["bind"],
         "resourceNames": ["admin", "edit", "view"]}]),
        binding("RoleBinding", "grantor", "ClusterRole", "grantor", [user("lead")], ns="team"))
    assert caps(m, "user:lead") == {}


def test_unauthenticated_binding_and_finding_locations():
    m = model(role("ClusterRole", "health", [{"nonResourceURLs": ["/healthz"], "verbs": ["get"]}]),
              binding("ClusterRoleBinding", "health", "ClusterRole", "health",
                      [{"kind": "Group", "name": "system:unauthenticated"}]),
              role("Role", "sec", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["watch"]}], ns="a"),
              binding("RoleBinding", "sec", "Role", "sec", [user("u7")], ns="a"))
    findings = {f.rule_id: f for f in m.findings()}
    assert findings["RBAC-UNAUTHENTICATED"].resource == "ClusterRoleBinding/health"
    sec = findings["RBAC-SECRETS-READ"]
    assert sec.file == "test.yaml" and sec.line > 1 and sec.detail == "User:u7"


def test_missing_role_ref_is_noted():
    m = model(binding("RoleBinding", "dangling", "Role", "ghost", [user("u8")], ns="a"))
    assert any("ghost" in n for n in m.notes)
