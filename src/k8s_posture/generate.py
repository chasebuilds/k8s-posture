"""Synthetic manifest generator with seeded violations and a ground-truth file.

Everything here is invented: app names are word pairs, hosts are under example.com,
images live on registry.example.com. The expected findings for each injected
violation are written by hand in VIOLATIONS and RBAC scenarios below; the generator
never calls the auditor to decide what the truth is.
"""

from __future__ import annotations

import json
import random
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .pss import CONTROL_BY_ID  # control levels only; the checks themselves are not used

REGISTRY = "registry.example.com"
NS_POOL = ["storefront", "billing", "catalog", "ledger", "notify", "search", "media", "intake"]
APP_A = ["acorn", "birch", "cedar", "delta", "ember", "fjord", "grove", "harbor", "iris", "juniper", "kestrel",
         "lumen", "maple", "nimbus", "onyx", "pebble", "quartz", "raven", "sable", "tundra"]
APP_B = ["api", "worker", "web", "cron", "queue", "cache", "auth", "sync", "report", "proxy", "indexer", "relay"]
WORDS = ["amber", "cobalt", "garnet", "helix", "indigo", "jade", "slate", "topaz", "umber", "violet", "willow", "zinc"]
KINDS = ["Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"]

ALL_RBAC_CAPS = [
    "RBAC-WILDCARD", "RBAC-SECRETS-READ", "RBAC-CREATE-PODS", "RBAC-ESCALATE", "RBAC-BIND", "RBAC-IMPERSONATE",
    "RBAC-NODES-PROXY", "RBAC-CSR-APPROVE", "RBAC-TOKEN-REQUEST", "RBAC-PV-CREATE", "RBAC-WEBHOOK-CONTROL",
    "RBAC-NAMESPACE-PATCH",
]
# A namespaced RoleBinding to a full wildcard role cannot grant cluster-scoped resources.
NAMESPACED_WILDCARD_CAPS = [
    "RBAC-WILDCARD", "RBAC-SECRETS-READ", "RBAC-CREATE-PODS", "RBAC-ESCALATE", "RBAC-BIND", "RBAC-IMPERSONATE",
    "RBAC-TOKEN-REQUEST", "RBAC-NAMESPACE-PATCH",
]


def _digest(rng: random.Random) -> str:
    return f"sha256:{rng.getrandbits(256):064x}"


def _hardened_container(name: str, image: str, port: int | None) -> dict:
    c = {
        "name": name,
        "image": image,
        "securityContext": {
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]},
        },
        "resources": {
            "requests": {"cpu": "50m", "memory": "64Mi"},
            "limits": {"cpu": "250m", "memory": "128Mi"},
        },
        "env": [{"name": "LOG_LEVEL", "value": "info"}, {"name": "TOKEN_TTL", "value": "300"}],
        "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}],
    }
    if port:
        c["ports"] = [{"name": "http", "containerPort": port, "protocol": "TCP"}]
    return c


def _hardened_pod(rng: random.Random, app: str, sa: str, port: int, with_init: bool) -> tuple[dict, dict]:
    labels = {"app": app, "tier": rng.choice(["frontend", "backend"])}
    spec = {
        "serviceAccountName": sa,
        "automountServiceAccountToken": False,
        "securityContext": {
            "runAsNonRoot": True,
            "runAsUser": 10001,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "containers": [_hardened_container("app", f"{REGISTRY}/apps/{app}@{_digest(rng)}", port)],
        "volumes": [{"name": "tmp", "emptyDir": {}}, {"name": "config", "configMap": {"name": f"{app}-config"}}],
    }
    if with_init:
        spec["initContainers"] = [_hardened_container("init", f"{REGISTRY}/tools/init@{_digest(rng)}", None)]
    return {"labels": labels}, spec


def _app(spec: dict) -> dict:
    return spec["containers"][0]


def _sc(c: dict) -> dict:
    return c.setdefault("securityContext", {})


# Each violation: group (at most one per group per pod), mutation, expected (rule, detail) pairs.
# detail "" = pod-level; "{c}" = main container name; other strings are literal.
@dataclass
class Violation:
    name: str
    group: str
    expected: list[tuple[str, str]]
    linux: bool = True  # not compatible with a windows pod


def _mutate(name: str, meta: dict, spec: dict, app: str) -> None:
    c = _app(spec)
    pod_sc = spec["securityContext"]
    if name == "privileged":
        _sc(c)["privileged"] = True
    elif name == "host_network":
        spec["hostNetwork"] = True
    elif name == "host_pid":
        spec["hostPID"] = True
    elif name == "cap_sys_admin":
        _sc(c)["capabilities"]["add"] = ["SYS_ADMIN"]
    elif name == "cap_chown":
        _sc(c)["capabilities"]["add"] = ["CHOWN"]
    elif name == "no_drop_all":
        _sc(c)["capabilities"] = {"drop": ["NET_RAW"]}
    elif name == "net_bind_ok":
        _sc(c)["capabilities"]["add"] = ["NET_BIND_SERVICE"]
    elif name == "hostpath":
        spec["volumes"].append({"name": "host-logs", "hostPath": {"path": "/var/log", "type": "Directory"}})
    elif name == "nfs_volume":
        spec["volumes"].append({"name": "shared", "nfs": {"server": "nfs.example.com", "path": "/exports/shared"}})
    elif name == "projected_ok":
        spec["volumes"].append({"name": "bundle", "projected": {"sources": [{"configMap": {"name": f"{app}-ca"}}]}})
    elif name == "host_port":
        c.setdefault("ports", [{"name": "http", "containerPort": 8080, "protocol": "TCP"}])
        c["ports"][0]["hostPort"] = 8443
    elif name == "host_probe":
        c["livenessProbe"] = {"httpGet": {"path": "/healthz", "port": 8080, "host": "192.0.2.10"}}
    elif name == "probe_ok":
        c["readinessProbe"] = {"httpGet": {"path": "/ready", "port": 8080}}
    elif name == "apparmor_field":
        _sc(c)["appArmorProfile"] = {"type": "Unconfined"}
    elif name == "apparmor_annotation":
        meta.setdefault("annotations", {})["container.apparmor.security.beta.kubernetes.io/app"] = "unconfined"
    elif name == "apparmor_ok":
        pod_sc["appArmorProfile"] = {"type": "RuntimeDefault"}
    elif name == "selinux_type":
        pod_sc["seLinuxOptions"] = {"type": "spc_t"}
    elif name == "selinux_user":
        _sc(c)["seLinuxOptions"] = {"user": "system_u"}
    elif name == "selinux_ok":
        pod_sc["seLinuxOptions"] = {"type": "container_t", "level": "s0:c123,c456"}
    elif name == "proc_unmasked":
        _sc(c)["procMount"] = "Unmasked"
    elif name == "seccomp_unconfined":
        pod_sc["seccompProfile"] = {"type": "Unconfined"}
    elif name == "seccomp_missing":
        del pod_sc["seccompProfile"]
    elif name == "seccomp_localhost_ok":
        del pod_sc["seccompProfile"]
        for ctr in spec["containers"] + spec.get("initContainers", []):
            _sc(ctr)["seccompProfile"] = {"type": "Localhost", "localhostProfile": "profiles/app.json"}
    elif name == "sysctl_unsafe":
        pod_sc["sysctls"] = [{"name": "kernel.msgmax", "value": "65536"}]
    elif name == "sysctl_safe":
        pod_sc["sysctls"] = [{"name": "net.ipv4.tcp_syncookies", "value": "1"}]
    elif name == "priv_esc_true":
        _sc(c)["allowPrivilegeEscalation"] = True
    elif name == "priv_esc_missing":
        del _sc(c)["allowPrivilegeEscalation"]
    elif name == "run_as_user_0":
        _sc(c)["runAsUser"] = 0
    elif name == "non_root_missing":
        del pod_sc["runAsNonRoot"]
    elif name == "non_root_false":
        _sc(c)["runAsNonRoot"] = False
    elif name == "host_process":
        _sc(c)["windowsOptions"] = {"hostProcess": True}
    elif name == "windows_ok":
        spec["os"] = {"name": "windows"}
        del pod_sc["seccompProfile"]
        for ctr in spec["containers"] + spec.get("initContainers", []):
            ctr["securityContext"].pop("allowPrivilegeEscalation", None)
            ctr["securityContext"].pop("capabilities", None)
    elif name == "image_latest":
        c["image"] = f"{REGISTRY}/apps/{app}:latest"
    elif name == "image_untagged":
        c["image"] = f"{REGISTRY}/apps/{app}"
    elif name == "image_tag":
        c["image"] = f"{REGISTRY}/apps/{app}:1.4.2"
    elif name == "image_port_ok":
        c["image"] = f"{REGISTRY}:5000/apps/{app}@sha256:{'ab' * 32}"
    elif name == "no_requests":
        del c["resources"]["requests"]
    elif name == "no_limits":
        c["resources"]["limits"].pop("memory")
    elif name == "automount":
        del spec["automountServiceAccountToken"]
    elif name == "secret_env":
        c["env"].append({"name": "DB_PASSWORD", "value": "synthetic-not-a-secret"})
    elif name == "secret_env_ref_ok":
        c["env"].append({"name": "API_TOKEN", "valueFrom": {"secretKeyRef": {"name": f"{app}-creds", "key": "token"}}})
    else:
        raise KeyError(name)


VIOLATIONS: list[Violation] = [
    Violation("privileged", "privileged", [("PSS-PRIVILEGED", "")]),
    Violation("host_network", "hostns", [("PSS-HOST-NAMESPACES", "")]),
    Violation("host_pid", "hostns", [("PSS-HOST-NAMESPACES", "")]),
    Violation("cap_sys_admin", "caps", [("PSS-CAPABILITIES-BASELINE", ""), ("PSS-CAPABILITIES-RESTRICTED", "")]),
    Violation("cap_chown", "caps", [("PSS-CAPABILITIES-RESTRICTED", "")]),
    Violation("no_drop_all", "caps", [("PSS-CAPABILITIES-RESTRICTED", "")]),
    Violation("hostpath", "volume", [("PSS-HOSTPATH-VOLUMES", ""), ("PSS-VOLUME-TYPES", ""),
                                     ("VOL-HOSTPATH", "host-logs")]),
    Violation("nfs_volume", "volume", [("PSS-VOLUME-TYPES", "")]),
    Violation("host_port", "hostport", [("PSS-HOST-PORTS", "")]),
    Violation("host_probe", "probe", [("PSS-HOST-PROBES", "")]),
    Violation("apparmor_field", "apparmor", [("PSS-APPARMOR", "")]),
    Violation("apparmor_annotation", "apparmor", [("PSS-APPARMOR", "")]),
    Violation("selinux_type", "selinux", [("PSS-SELINUX", "")]),
    Violation("selinux_user", "selinux", [("PSS-SELINUX", "")]),
    Violation("proc_unmasked", "proc", [("PSS-PROC-MOUNT", "")]),
    Violation("seccomp_unconfined", "seccomp", [("PSS-SECCOMP-BASELINE", ""), ("PSS-SECCOMP-RESTRICTED", "")]),
    Violation("seccomp_missing", "seccomp", [("PSS-SECCOMP-RESTRICTED", "")]),
    Violation("sysctl_unsafe", "sysctl", [("PSS-SYSCTLS", "")]),
    Violation("priv_esc_true", "privesc", [("PSS-PRIVILEGE-ESCALATION", "")]),
    Violation("priv_esc_missing", "privesc", [("PSS-PRIVILEGE-ESCALATION", "")]),
    Violation("run_as_user_0", "runasuser", [("PSS-RUN-AS-USER", "")]),
    Violation("non_root_missing", "nonroot", [("PSS-RUN-AS-NON-ROOT", "")]),
    Violation("non_root_false", "nonroot", [("PSS-RUN-AS-NON-ROOT", "")]),
    Violation("host_process", "hostprocess", [("PSS-HOST-PROCESS", "")]),
    Violation("image_latest", "image", [("IMG-LATEST", "{c}"), ("IMG-NO-DIGEST", "{c}")]),
    Violation("image_untagged", "image", [("IMG-LATEST", "{c}"), ("IMG-NO-DIGEST", "{c}")]),
    Violation("image_tag", "image", [("IMG-NO-DIGEST", "{c}")]),
    Violation("no_requests", "requests", [("RES-MISSING-REQUESTS", "{c}")]),
    Violation("no_limits", "limits", [("RES-MISSING-LIMITS", "{c}")]),
    Violation("automount", "automount", [("SA-AUTOMOUNT", "")]),
    Violation("secret_env", "env", [("SECRET-ENV-LITERAL", "{c}/DB_PASSWORD")]),
]
# Look-alikes that must NOT produce findings. Used alone in hardened sets and mixed into vulnerable ones.
NEGATIVES: list[Violation] = [
    Violation("net_bind_ok", "caps", []),
    Violation("projected_ok", "volume", []),
    Violation("probe_ok", "probe", []),
    Violation("apparmor_ok", "apparmor", []),
    Violation("selinux_ok", "selinux", []),
    Violation("seccomp_localhost_ok", "seccomp", []),
    Violation("sysctl_safe", "sysctl", []),
    Violation("image_port_ok", "image", []),
    Violation("secret_env_ref_ok", "env", []),
    Violation("windows_ok", "os", [], linux=False),
]
WINDOWS_CONFLICTS = {"caps", "seccomp", "privesc", "os"}


@dataclass
class Truth:
    findings: set[tuple[str, str, str]] = field(default_factory=set)
    pss_levels: dict[str, str] = field(default_factory=dict)
    injected: dict[str, list[str]] = field(default_factory=dict)

    def add(self, rule: str, resource: str, detail: str = "") -> None:
        self.findings.add((rule, resource, detail))

    def to_dict(self) -> dict:
        return {
            "note": "Synthetic ground truth written by the generator from its own violation table.",
            "findings": [{"rule_id": r, "resource": res, "detail": d} for r, res, d in sorted(self.findings)],
            "pss_levels": dict(sorted(self.pss_levels.items())),
            "injected": dict(sorted(self.injected.items())),
        }


def _wrap(kind: str, name: str, ns: str, meta: dict, spec: dict) -> dict:
    template = {"metadata": meta, "spec": spec}
    selector = {"matchLabels": {"app": meta["labels"]["app"]}}
    if kind == "Pod":
        return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": ns, **meta}, "spec": spec}
    if kind == "Job":
        spec["restartPolicy"] = "Never"
        return {"apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": name, "namespace": ns},
                "spec": {"backoffLimit": 2, "template": template}}
    if kind == "CronJob":
        spec["restartPolicy"] = "OnFailure"
        return {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": name, "namespace": ns},
                "spec": {"schedule": "15 3 * * *", "jobTemplate": {"spec": {"template": template}}}}
    body = {"selector": selector, "template": template}
    if kind in ("Deployment", "ReplicaSet", "StatefulSet"):
        body["replicas"] = 2
    if kind == "StatefulSet":
        body["serviceName"] = name
    return {"apiVersion": "apps/v1", "kind": kind, "metadata": {"name": name, "namespace": ns}, "spec": body}


def _pick_violations(rng: random.Random, hardened: bool, pending: list[Violation]) -> list[Violation]:
    """Pick violations for one pod. `pending` holds violations not used yet in this seed, so every
    violation appears at least once per seed; the rest are random."""
    chosen: list[Violation] = []
    groups: set[str] = set()
    count = 0 if hardened else rng.choice([0, 1, 2, 2, 3, 3])
    for pool in ([] if hardened else [list(pending), rng.sample(VIOLATIONS, len(VIOLATIONS))]):
        for v in pool:
            if len(chosen) >= count:
                break
            if v.group not in groups:
                chosen.append(v)
                groups.add(v.group)
                if v in pending:
                    pending.remove(v)
    for neg in rng.sample(NEGATIVES, len(NEGATIVES)):
        if rng.random() < (0.35 if hardened else 0.2) and neg.group not in groups:
            if not neg.linux and groups & WINDOWS_CONFLICTS:
                continue
            if neg.linux is False:
                groups |= WINDOWS_CONFLICTS
            chosen.append(neg)
            groups.add(neg.group)
    return chosen


def _dump_multi(docs: list[dict], header: str = "") -> str:
    parts = []
    for d in docs:
        parts.append(yaml.safe_dump(d, sort_keys=False, default_flow_style=False))
    return header + "---\n" + "---\n".join(parts)


def generate(out: Path, seed: int, hardened: bool = False) -> Truth:
    rng = random.Random(seed * 7919 + (1 if hardened else 0))
    truth = Truth()
    manifests = out / "manifests"
    manifests.mkdir(parents=True, exist_ok=True)
    namespaces = sorted(rng.sample(NS_POOL, 4))
    pending = rng.sample(VIOLATIONS, len(VIOLATIONS))
    used_names: set[str] = set()

    ns_docs = [{"apiVersion": "v1", "kind": "Namespace",
                "metadata": {"name": ns, "labels": {"team": ns, "pod-security.kubernetes.io/enforce": "restricted"}}}
               for ns in namespaces]
    (manifests / "namespaces.yaml").write_text(_dump_multi(ns_docs), encoding="utf-8")

    for ni, ns in enumerate(namespaces):
        app_dir = manifests / "apps" / ns
        app_dir.mkdir(parents=True, exist_ok=True)
        workloads, services, sas = [], [], []
        ingress_hosts = []
        for _ in range(rng.randint(5, 7)):
            while True:
                app = f"{rng.choice(APP_A)}-{rng.choice(APP_B)}"
                if app not in used_names:
                    used_names.add(app)
                    break
            kind = rng.choice(KINDS)
            port = rng.choice([8080, 8443, 9090, 3000])
            meta, spec = _hardened_pod(rng, app, app, port, with_init=rng.random() < 0.3)
            chosen = _pick_violations(rng, hardened, pending)
            ref = f"{kind}/{ns}/{app}"
            for v in chosen:
                _mutate(v.name, meta, spec, app)
                for rule, detail in v.expected:
                    truth.add(rule, ref, detail.replace("{c}", "app"))
            truth.injected[ref] = [v.name for v in chosen]
            pss = {r for v in chosen for r, _ in v.expected if r.startswith("PSS-")}
            if any(CONTROL_BY_ID[r].level == "baseline" for r in pss):
                truth.pss_levels[ref] = "privileged"
            elif pss:
                truth.pss_levels[ref] = "baseline"
            else:
                truth.pss_levels[ref] = "restricted"
            workloads.append(_wrap(kind, app, ns, meta, spec))
            sas.append({"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": app, "namespace": ns}})
            stype = "ClusterIP"
            if not hardened and rng.random() < 0.35:
                stype = rng.choice(["LoadBalancer", "NodePort"])
                truth.add("SVC-EXPOSED", f"Service/{ns}/{app}")
            svc = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": app, "namespace": ns},
                   "spec": {"type": stype, "selector": {"app": app},
                            "ports": [{"name": "http", "port": 80, "targetPort": port, "protocol": "TCP"}]}}
            services.append(svc)
            ingress_hosts.append((app, f"{app}.{ns}.example.com"))

        header = "".join(f"# Source: synthetic-chart/templates/{w['metadata']['name']}.yaml\n" for w in workloads[:1])
        if ni == 0:
            # helm-template style multi-document output with "# Source:" comments between documents
            body = "".join(
                f"---\n# Source: synthetic-chart/templates/{w['metadata']['name']}.yaml\n"
                + yaml.safe_dump(w, sort_keys=False) for w in workloads
            )
            (app_dir / "rendered.yaml").write_text(body, encoding="utf-8")
        elif ni == 1:
            listing = {"apiVersion": "v1", "kind": "List", "items": workloads}
            (app_dir / "workloads.yaml").write_text(yaml.safe_dump(listing, sort_keys=False), encoding="utf-8")
        else:
            (app_dir / "workloads.yaml").write_text(_dump_multi(workloads, header), encoding="utf-8")
        (app_dir / "serviceaccounts.yaml").write_text(_dump_multi(sas), encoding="utf-8")
        svc_list = {"apiVersion": "v1", "kind": "List", "items": services}
        (app_dir / "services.json").write_text(json.dumps(svc_list, indent=2) + "\n", encoding="utf-8")

        tls = hardened or rng.random() < 0.5
        ing_name = f"{ns}-edge"
        ingress = {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress",
                   "metadata": {"name": ing_name, "namespace": ns},
                   "spec": {"ingressClassName": "edge",
                            "rules": [{"host": h, "http": {"paths": [{
                                "path": "/", "pathType": "Prefix",
                                "backend": {"service": {"name": a, "port": {"number": 80}}}}]}}
                                for a, h in ingress_hosts]}}
        if tls:
            ingress["spec"]["tls"] = [{"hosts": [h for _, h in ingress_hosts], "secretName": f"{ns}-tls"}]
        else:
            truth.add("INGRESS-NO-TLS", f"Ingress/{ns}/{ing_name}")
        (app_dir / "ingress.yaml").write_text(_dump_multi([ingress]), encoding="utf-8")

        policies = [
            {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
             "metadata": {"name": "default-deny-all", "namespace": ns},
             "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}},
            {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
             "metadata": {"name": "allow-same-namespace", "namespace": ns},
             "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"],
                      "ingress": [{"from": [{"podSelector": {}}]}],
                      "egress": [{"to": [{"podSelector": {}}]},
                                 {"to": [{"namespaceSelector": {"matchLabels": {
                                     "kubernetes.io/metadata.name": "kube-system"}}}],
                                  "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}]}},
        ]
        if ni == 0 and len(namespaces) > 1:
            policies.append({
                "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                "metadata": {"name": "allow-from-" + namespaces[1], "namespace": ns},
                "spec": {"podSelector": {"matchLabels": {"tier": "frontend"}}, "policyTypes": ["Ingress"],
                         "ingress": [{"from": [{"namespaceSelector": {"matchLabels": {"team": namespaces[1]}}}],
                                      "ports": [{"protocol": "TCP", "port": "http"}]}]}})
        if ni == 1 and len(namespaces) > 1:
            policies.append({
                "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                "metadata": {"name": "allow-egress-to-" + namespaces[0], "namespace": ns},
                "spec": {"podSelector": {}, "policyTypes": ["Egress"],
                         "egress": [{"to": [{"namespaceSelector": {"matchLabels": {"team": namespaces[0]}}}]}]}})
        (app_dir / "netpol.yaml").write_text(_dump_multi(policies), encoding="utf-8")

    _rbac(rng, manifests / "rbac", namespaces, truth, hardened)
    (out / "truth.json").write_text(json.dumps(truth.to_dict(), indent=2) + "\n", encoding="utf-8")
    return truth


def _role(kind: str, name: str, rules: list[dict], ns: str | None = None, labels: dict | None = None,
          aggregate: dict | None = None) -> dict:
    md: dict = {"name": name}
    if ns:
        md["namespace"] = ns
    if labels:
        md["labels"] = labels
    doc = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind, "metadata": md}
    if aggregate:
        doc["aggregationRule"] = {"clusterRoleSelectors": [{"matchLabels": aggregate}]}
    else:
        doc["rules"] = rules
    return doc


def _binding(kind: str, name: str, role_kind: str, role: str, subjects: list[dict], ns: str | None = None) -> dict:
    md: dict = {"name": name}
    if ns:
        md["namespace"] = ns
    return {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind, "metadata": md,
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": role_kind, "name": role},
            "subjects": subjects}


def _sa(name: str, ns: str) -> dict:
    return {"kind": "ServiceAccount", "name": name, "namespace": ns}


def _user(name: str) -> dict:
    return {"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": name}


def _group(name: str) -> dict:
    return {"kind": "Group", "apiGroup": "rbac.authorization.k8s.io", "name": name}


def _rbac(rng: random.Random, out: Path, app_namespaces: list[str], truth: Truth, hardened: bool) -> None:
    out.mkdir(parents=True, exist_ok=True)
    roles: list[dict] = []
    bindings: list[dict] = []
    accounts: list[dict] = []
    extra: list[dict] = []
    w = rng.sample(WORDS, len(WORDS))
    tools_a, tools_b, infra = f"tools-{w[0]}", f"tools-{w[1]}", f"infra-{w[2]}"
    extra += [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": n}} for n in (tools_a, tools_b, infra)]

    def account(name: str, ns: str) -> None:
        accounts.append({"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": name, "namespace": ns},
                         "automountServiceAccountToken": False})

    def want(rule: str, subject: str) -> None:
        truth.add(rule, "", subject)

    if hardened:
        ns = app_namespaces[0]
        roles.append(_role("Role", "config-reader", [
            {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "list", "watch"]}], ns))
        bindings.append(_binding("RoleBinding", "config-reader", "Role", "config-reader", [_sa("reader", ns)], ns))
        account("reader", ns)
        roles.append(_role("ClusterRole", "pod-viewer", [], labels=None, aggregate={"rbac.example.com/view": "true"}))
        roles.append(_role("ClusterRole", "pod-viewer-pods", [
            {"apiGroups": [""], "resources": ["pods", "pods/log"], "verbs": ["get", "list", "watch"]}],
            labels={"rbac.example.com/view": "true"}))
        bindings.append(_binding("ClusterRoleBinding", "pod-viewer", "ClusterRole", "pod-viewer",
                                 [_group(f"viewers-{w[3]}")]))
        # Delegation limited to named roles: the documented role-grantor pattern, not flagged.
        roles.append(_role("ClusterRole", "role-grantor", [
            {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["rolebindings"], "verbs": ["create"]},
            {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterroles"], "verbs": ["bind"],
             "resourceNames": ["view"]}]))
        bindings.append(_binding("RoleBinding", "role-grantor", "ClusterRole", "role-grantor",
                                 [_user(f"lead-{w[4]}")], ns))
    else:
        scen = {s for s in ("secrets", "chain", "escalate", "bind", "impersonate", "nodes", "csr", "aggregate",
                            "token", "nswild", "legacy", "pv", "webhook", "nspatch", "unauth") if rng.random() < 0.85}
        scen |= {"chain", "aggregate", "token"}  # always exercise the multi-hop and aggregation cases
        app_ns = rng.choice(app_namespaces)
        if "secrets" in scen:
            u = f"dev-{w[3]}"
            roles.append(_role("Role", "secret-reader", [
                {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}], app_ns))
            bindings.append(_binding("RoleBinding", "secret-reader", "Role", "secret-reader", [_user(u)], app_ns))
            want("RBAC-SECRETS-READ", f"User:{u}")
        if "chain" in scen:
            account("ci-runner", tools_a)
            account("ops-bot", tools_a)
            roles.append(_role("Role", "deployer", [
                {"apiGroups": ["apps"], "resources": ["deployments"], "verbs": ["get", "create", "update"]}], tools_a))
            bindings.append(_binding("RoleBinding", "ci-deployer", "Role", "deployer",
                                     [_sa("ci-runner", tools_a)], tools_a))
            roles.append(_role("ClusterRole", "ops-admin", [
                {"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]))
            bindings.append(_binding("ClusterRoleBinding", "ops-admin", "ClusterRole", "ops-admin",
                                     [_sa("ops-bot", tools_a)]))
            want("RBAC-CREATE-PODS", f"ServiceAccount:{tools_a}/ci-runner")
            want("RBAC-ESCALATION-PATH", f"ServiceAccount:{tools_a}/ci-runner")
            for cap in ALL_RBAC_CAPS:
                want(cap, f"ServiceAccount:{tools_a}/ops-bot")
        if "escalate" in scen:
            u = f"platform-{w[4]}"
            roles.append(_role("ClusterRole", "role-editor", [
                {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterroles"],
                 "verbs": ["get", "update", "escalate"]}]))
            bindings.append(_binding("ClusterRoleBinding", "role-editor", "ClusterRole", "role-editor", [_user(u)]))
            want("RBAC-ESCALATE", f"User:{u}")
        if "bind" in scen:
            g = f"release-{w[5]}"
            roles.append(_role("ClusterRole", "binder", [
                {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterroles"], "verbs": ["bind"]},
                {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterrolebindings"],
                 "verbs": ["create"]}]))
            bindings.append(_binding("ClusterRoleBinding", "binder", "ClusterRole", "binder", [_group(g)]))
            want("RBAC-BIND", f"Group:{g}")
        if "impersonate" in scen:
            account("support-bot", infra)
            roles.append(_role("ClusterRole", "impersonator", [
                {"apiGroups": [""], "resources": ["users", "groups", "serviceaccounts"], "verbs": ["impersonate"]}]))
            bindings.append(_binding("ClusterRoleBinding", "impersonator", "ClusterRole", "impersonator",
                                     [_sa("support-bot", infra)]))
            want("RBAC-IMPERSONATE", f"ServiceAccount:{infra}/support-bot")
        if "nodes" in scen or "legacy" in scen:
            account("metrics-agent", infra)
            roles.append(_role("ClusterRole", "node-debug", [
                {"apiGroups": [""], "resources": ["nodes/proxy"], "verbs": ["get"]},
                {"apiGroups": [""], "resources": ["nodes"], "verbs": ["get", "list"]}]))
            bindings.append(_binding("ClusterRoleBinding", "node-debug", "ClusterRole", "node-debug",
                                     [_sa("metrics-agent", infra)]))
            want("RBAC-NODES-PROXY", f"ServiceAccount:{infra}/metrics-agent")
        if "csr" in scen:
            u = f"pki-{w[6]}"
            roles.append(_role("ClusterRole", "cert-issuer", [
                {"apiGroups": ["certificates.k8s.io"], "resources": ["certificatesigningrequests"],
                 "verbs": ["create", "get"]},
                {"apiGroups": ["certificates.k8s.io"], "resources": ["certificatesigningrequests/approval"],
                 "verbs": ["update"]}]))
            bindings.append(_binding("ClusterRoleBinding", "cert-issuer", "ClusterRole", "cert-issuer", [_user(u)]))
            want("RBAC-CSR-APPROVE", f"User:{u}")
        if "aggregate" in scen:
            u = f"auditor-{w[7]}"
            label = {"rbac.example.com/aggregate-to-audit": "true"}
            roles.append(_role("ClusterRole", "audit-reader", [], aggregate=label))
            roles.append(_role("ClusterRole", "audit-secrets", [
                {"apiGroups": [""], "resources": ["secrets"], "verbs": ["list", "watch"]}], labels=label))
            roles.append(_role("ClusterRole", "audit-events", [
                {"apiGroups": [""], "resources": ["events"], "verbs": ["list"]}], labels=label))
            bindings.append(_binding("ClusterRoleBinding", "audit-reader", "ClusterRole", "audit-reader", [_user(u)]))
            want("RBAC-SECRETS-READ", f"User:{u}")
        if "token" in scen:
            u = f"intern-{w[8]}"
            account("deployer", tools_b)
            roles.append(_role("Role", "token-minter", [
                {"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"],
                 "resourceNames": ["deployer"]}], tools_b))
            bindings.append(_binding("RoleBinding", "token-minter", "Role", "token-minter", [_user(u)], tools_b))
            roles.append(_role("ClusterRole", "cluster-secret-view", [
                {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}]))
            bindings.append(_binding("ClusterRoleBinding", "deployer-secrets", "ClusterRole", "cluster-secret-view",
                                     [_sa("deployer", tools_b)]))
            want("RBAC-TOKEN-REQUEST", f"User:{u}")
            want("RBAC-ESCALATION-PATH", f"User:{u}")
            want("RBAC-SECRETS-READ", f"ServiceAccount:{tools_b}/deployer")
        if "nswild" in scen:
            g = f"team-{app_ns}"
            roles.append(_role("Role", "namespace-owner", [
                {"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}], app_ns))
            bindings.append(_binding("RoleBinding", "namespace-owner", "Role", "namespace-owner", [_group(g)], app_ns))
            for cap in NAMESPACED_WILDCARD_CAPS:
                want(cap, f"Group:{g}")
        if "legacy" in scen:
            u = f"viewer-{w[9]}"
            extra.append({"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/service-account-token",
                          "metadata": {"name": "metrics-agent-token", "namespace": infra,
                                       "annotations": {"kubernetes.io/service-account.name": "metrics-agent"}}})
            roles.append(_role("Role", "infra-secret-reader", [
                {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}], infra))
            bindings.append(_binding("RoleBinding", "infra-secret-reader", "Role", "infra-secret-reader",
                                     [_user(u)], infra))
            want("RBAC-SECRETS-READ", f"User:{u}")
            want("RBAC-ESCALATION-PATH", f"User:{u}")
        if "pv" in scen:
            u = f"storage-{w[10]}"
            roles.append(_role("ClusterRole", "volume-maker", [
                {"apiGroups": [""], "resources": ["persistentvolumes"], "verbs": ["create", "get"]}]))
            bindings.append(_binding("ClusterRoleBinding", "volume-maker", "ClusterRole", "volume-maker", [_user(u)]))
            want("RBAC-PV-CREATE", f"User:{u}")
        if "webhook" in scen:
            account("webhook-ctl", infra)
            roles.append(_role("ClusterRole", "webhook-manager", [
                {"apiGroups": ["admissionregistration.k8s.io"], "resources": ["mutatingwebhookconfigurations"],
                 "verbs": ["get", "create", "update"]}]))
            bindings.append(_binding("ClusterRoleBinding", "webhook-manager", "ClusterRole", "webhook-manager",
                                     [_sa("webhook-ctl", infra)]))
            want("RBAC-WEBHOOK-CONTROL", f"ServiceAccount:{infra}/webhook-ctl")
        if "nspatch" in scen:
            u = f"labeler-{w[11]}"
            roles.append(_role("Role", "ns-labeler", [
                {"apiGroups": [""], "resources": ["namespaces"], "verbs": ["get", "patch"]}], app_ns))
            bindings.append(_binding("RoleBinding", "ns-labeler", "Role", "ns-labeler", [_user(u)], app_ns))
            want("RBAC-NAMESPACE-PATCH", f"User:{u}")
        if "unauth" in scen:
            roles.append(_role("ClusterRole", "public-health", [
                {"nonResourceURLs": ["/healthz", "/livez"], "verbs": ["get"]}]))
            bindings.append(_binding("ClusterRoleBinding", "public-health", "ClusterRole", "public-health",
                                     [_group("system:unauthenticated")]))
            truth.add("RBAC-UNAUTHENTICATED", "ClusterRoleBinding/public-health", "Group:system:unauthenticated")
        truth.injected["rbac"] = sorted(scen)

    (out / "namespaces.yaml").write_text(_dump_multi(extra), encoding="utf-8")
    (out / "serviceaccounts.yaml").write_text(_dump_multi(accounts) if accounts else "", encoding="utf-8")
    (out / "roles.yaml").write_text(_dump_multi(roles), encoding="utf-8")
    (out / "bindings.yaml").write_text(_dump_multi(bindings), encoding="utf-8")

