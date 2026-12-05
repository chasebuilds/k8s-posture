"""RBAC analyzer: subject -> permission graph, risky capabilities, escalation paths.

Risk list follows the Kubernetes "Role Based Access Control Good Practices" page.
Aggregation follows the "Aggregated ClusterRoles" section of the RBAC reference:
the control plane fills an aggregated ClusterRole's rules from every ClusterRole
whose labels match one of its clusterRoleSelectors, overwriting any rules set by
hand.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from .findings import Finding
from .loader import PodView, Resource, dig, line_of
from .selectors import selector_matches

RBAC_GROUP = "rbac.authorization.k8s.io"
WORKLOAD_CREATE = (
    ("", "pods"),
    ("", "replicationcontrollers"),
    ("apps", "deployments"),
    ("apps", "statefulsets"),
    ("apps", "daemonsets"),
    ("apps", "replicasets"),
    ("batch", "jobs"),
    ("batch", "cronjobs"),
)
# Cluster-scoped resources: a RoleBinding (namespace scope) cannot grant them.
CLUSTER_RESOURCES = frozenset(
    {
        "nodes", "nodes/proxy", "persistentvolumes", "certificatesigningrequests",
        "certificatesigningrequests/approval", "validatingwebhookconfigurations",
        "mutatingwebhookconfigurations", "clusterroles", "clusterrolebindings", "users", "groups",
    }
)
# clusterroles may still be named in a namespaced Role for bind/escalate (the role-grantor pattern).
NAMESPACED_OK_FOR_BIND = frozenset({"clusterroles"})


@dataclass(frozen=True, order=True)
class Subject:
    kind: str  # User | Group | ServiceAccount
    name: str
    namespace: str = ""

    @property
    def id(self) -> str:
        if self.kind == "ServiceAccount":
            return f"ServiceAccount:{self.namespace}/{self.name}"
        return f"{self.kind}:{self.name}"

    def groups(self) -> list[Subject]:
        """Groups the authenticator puts this subject in."""
        if self.kind == "ServiceAccount":
            return [
                Subject("Group", "system:serviceaccounts"),
                Subject("Group", f"system:serviceaccounts:{self.namespace}"),
                Subject("Group", "system:authenticated"),
            ]
        if self.kind == "User" and self.name != "system:anonymous":
            return [Subject("Group", "system:authenticated")]
        return []


def parse_subject(text: str) -> Subject:
    t = text.strip()
    if t.startswith("system:serviceaccount:"):
        parts = t.split(":")
        if len(parts) == 4:
            return Subject("ServiceAccount", parts[3], parts[2])
    kind, sep, rest = t.partition(":")
    if not sep:
        raise ValueError(f"subject must look like sa:NAMESPACE/NAME, user:NAME or group:NAME, got {text!r}")
    k = kind.lower()
    if k in ("sa", "serviceaccount"):
        ns, slash, name = rest.partition("/")
        if not slash:
            raise ValueError("service account subjects need NAMESPACE/NAME")
        return Subject("ServiceAccount", name, ns)
    if k == "user":
        return Subject("User", rest)
    if k == "group":
        return Subject("Group", rest)
    raise ValueError(f"unknown subject kind {kind!r}")


@dataclass
class PolicyRule:
    api_groups: tuple[str, ...]
    resources: tuple[str, ...]
    verbs: tuple[str, ...]
    resource_names: tuple[str, ...]
    non_resource_urls: tuple[str, ...]
    source: Resource  # the Role/ClusterRole that literally contains this rule
    index: int
    line: int

    def describe(self) -> str:
        groups = ",".join(g or "core" for g in self.api_groups) or "-"
        names = f" names={','.join(self.resource_names)}" if self.resource_names else ""
        if self.non_resource_urls:
            return f"verbs={','.join(self.verbs)} urls={','.join(self.non_resource_urls)}"
        return f"verbs={','.join(self.verbs)} groups={groups} resources={','.join(self.resources)}{names}"

    def allows(self, verb: str, group: str, resource: str, sub: str = "", name: str | None = None) -> bool:
        if not ("*" in self.verbs or verb in self.verbs):
            return False
        if not ("*" in self.api_groups or group in self.api_groups):
            return False
        full = f"{resource}/{sub}" if sub else resource
        if not any(r == "*" or r == full or (sub and r == f"*/{sub}") for r in self.resources):
            return False
        if self.resource_names:
            return name is not None and name in self.resource_names
        return True


@dataclass
class RoleDef:
    resource: Resource
    rules: list[PolicyRule]
    aggregated_from: list[str] = field(default_factory=list)

    @property
    def kind(self) -> str:
        return self.resource.kind

    @property
    def name(self) -> str:
        return self.resource.name

    @property
    def label(self) -> str:
        if self.kind == "Role":
            return f"Role {self.resource.namespace}/{self.name}"
        return f"ClusterRole {self.name}"


@dataclass
class Grant:
    subject: Subject
    role: RoleDef
    rule: PolicyRule
    scope: str  # namespace, or "*" for cluster-wide
    binding: Resource

    def explain(self) -> str:
        where = "cluster-wide" if self.scope == "*" else f"in namespace {self.scope}"
        via = f"{self.binding.kind} {self.binding.name}"
        src = ""
        if self.rule.source is not self.role.resource:
            src = f" (aggregated from ClusterRole {self.rule.source.name})"
        return f"{via} -> {self.role.label}{src}: {self.rule.describe()} {where}"


def _as_tuple(value) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, list):
        return tuple("" if v is None else str(v) for v in value)
    return (str(value),)


def _rules_of(res: Resource) -> list[PolicyRule]:
    out = []
    for i, rule in enumerate(res.obj.get("rules") or []):
        if not isinstance(rule, dict):
            continue
        out.append(
            PolicyRule(
                api_groups=_as_tuple(rule.get("apiGroups")),
                resources=_as_tuple(rule.get("resources")),
                verbs=_as_tuple(rule.get("verbs")),
                resource_names=_as_tuple(rule.get("resourceNames")),
                non_resource_urls=_as_tuple(rule.get("nonResourceURLs")),
                source=res,
                index=i,
                line=line_of(rule) or res.line,
            )
        )
    return out


@dataclass
class Capability:
    rule_id: str
    scope: str
    grants: list[Grant]
    note: str = ""
    names: tuple[str, ...] = ()


@dataclass
class Edge:
    target: Subject
    how: str
    grant: Grant


@dataclass
class EscalationPath:
    start: Subject
    hops: list[Edge]
    terminal: Capability
    terminal_subject: Subject

    def explain(self) -> list[str]:
        lines = []
        cur = self.start
        for hop in self.hops:
            lines.append(f"{cur.id} {hop.how} {hop.target.id}  [{hop.grant.explain()}]")
            cur = hop.target
        lines.append(f"{cur.id} then holds {TERMINAL_TEXT.get(self.terminal.rule_id, self.terminal.rule_id)} "
                     f"[{self.terminal.grants[0].explain()}]")
        return lines


TERMINAL_TEXT = {
    "RBAC-WILDCARD": "full cluster-admin (all verbs on all resources cluster-wide)",
    "RBAC-ESCALATE": "escalate on roles cluster-wide, so it can grant itself any permission",
    "RBAC-BIND": "bind on roles cluster-wide, so it can bind itself to any role",
    "RBAC-IMPERSONATE": "unrestricted user/group impersonation, which includes system:masters",
    "RBAC-CSR-APPROVE": "CSR create + approval, so it can mint client certificates for any identity",
    "RBAC-NODES-PROXY": "nodes/proxy, which allows exec into any pod through the kubelet",
    "RBAC-SECRETS-READ": "read access to every Secret in the cluster",
    "RBAC-WEBHOOK-CONTROL": "control of admission webhooks that see every admitted object",
}


class RbacModel:
    def __init__(self, resources: list[Resource], pods: list[PodView] | None = None) -> None:
        self.roles: dict[tuple[str, str], RoleDef] = {}  # (namespace, name) for Role; ("", name) for ClusterRole
        self.bindings: list[Resource] = []
        self.service_accounts: dict[tuple[str, str], Resource] = {}
        self.sa_token_secrets: dict[tuple[str, str], list[Resource]] = {}
        self.namespaces: set[str] = set()
        self.notes: list[str] = []
        self.grants: list[Grant] = []
        self._cap_cache: dict[Subject, list[Capability]] = {}
        clusterroles: list[Resource] = []
        for res in resources:
            if res.namespace:
                self.namespaces.add(res.namespace)
            if res.kind == "Namespace":
                self.namespaces.add(res.name)
            elif res.kind == "Role":
                self.roles[(res.namespace or "default", res.name)] = RoleDef(res, _rules_of(res))
            elif res.kind == "ClusterRole":
                clusterroles.append(res)
            elif res.kind in ("RoleBinding", "ClusterRoleBinding"):
                self.bindings.append(res)
            elif res.kind == "ServiceAccount":
                self.service_accounts[(res.namespace or "default", res.name)] = res
            elif res.kind == "Secret" and res.obj.get("type") == "kubernetes.io/service-account-token":
                sa_name = (res.metadata.get("annotations") or {}).get("kubernetes.io/service-account.name")
                if sa_name:
                    self.sa_token_secrets.setdefault((res.namespace or "default", str(sa_name)), []).append(res)
        self._resolve_clusterroles(clusterroles)
        self.pod_service_accounts: set[tuple[str, str]] = set()
        for pv in pods or []:
            self.pod_service_accounts.add((pv.namespace, pv.service_account))
        self._build_grants()

    # -------------------------------------------------------------- roles

    def _resolve_clusterroles(self, clusterroles: list[Resource]) -> None:
        defs = {res.name: RoleDef(res, _rules_of(res)) for res in clusterroles}
        aggregated = {
            res.name: dig(res.obj, "aggregationRule", "clusterRoleSelectors") or []
            for res in clusterroles
            if isinstance(res.obj.get("aggregationRule"), dict)
        }
        for name in aggregated:
            if defs[name].rules:
                self.notes.append(
                    f"ClusterRole {name} has an aggregationRule and hand-written rules; the control plane "
                    "overwrites those rules, so they are ignored here"
                )
            defs[name].rules = []
        # Aggregated roles can select other aggregated roles: iterate to a fixed point.
        for _ in range(len(defs) + 1):
            changed = False
            for name, selectors in aggregated.items():
                rules: list[PolicyRule] = []
                sources: list[str] = []
                for other in sorted(defs):
                    if other == name:
                        continue
                    labels = defs[other].resource.labels
                    if any(selector_matches(sel, labels) for sel in selectors if isinstance(sel, dict)):
                        rules.extend(defs[other].rules)
                        sources.append(other)
                if [id(r) for r in rules] != [id(r) for r in defs[name].rules]:
                    defs[name].rules = rules
                    defs[name].aggregated_from = sources
                    changed = True
            if not changed:
                break
        for name, d in defs.items():
            self.roles[("", name)] = d

    def _build_grants(self) -> None:
        for b in self.bindings:
            ref = b.obj.get("roleRef") or {}
            rkind, rname = ref.get("kind"), str(ref.get("name", ""))
            if b.kind == "ClusterRoleBinding":
                scope = "*"
                role = self.roles.get(("", rname)) if rkind == "ClusterRole" else None
            else:
                scope = b.namespace or "default"
                role = self.roles.get(("", rname)) if rkind == "ClusterRole" else self.roles.get((scope, rname))
            if role is None:
                self.notes.append(f"{b.kind} {b.ref}: roleRef {rkind} {rname} is not in the inputs")
                continue
            for s in b.obj.get("subjects") or []:
                if not isinstance(s, dict):
                    continue
                kind = str(s.get("kind", ""))
                if kind == "ServiceAccount":
                    subj = Subject(kind, str(s.get("name", "")), str(s.get("namespace") or b.namespace or "default"))
                elif kind in ("User", "Group"):
                    subj = Subject(kind, str(s.get("name", "")))
                else:
                    continue
                for rule in role.rules:
                    self.grants.append(Grant(subj, role, rule, scope, b))

    # -------------------------------------------------------------- queries

    def subjects(self) -> list[Subject]:
        found = {g.subject for g in self.grants}
        for ns, name in self.service_accounts:
            found.add(Subject("ServiceAccount", name, ns))
        for ns, name in self.pod_service_accounts:
            found.add(Subject("ServiceAccount", name, ns))
        return sorted(found)

    def grants_for(self, subject: Subject) -> list[Grant]:
        ids = {subject, *subject.groups()}
        return [g for g in self.grants if g.subject in ids]

    def known_service_accounts(self, namespace: str) -> list[Subject]:
        """ServiceAccounts in scope: declared, used by pods, named in bindings, plus each namespace's 'default'."""
        pairs = set(self.service_accounts) | self.pod_service_accounts
        pairs |= {(g.subject.namespace, g.subject.name) for g in self.grants if g.subject.kind == "ServiceAccount"}
        pairs |= {(ns, "default") for ns in self.namespaces}
        if namespace != "*":
            pairs.add((namespace, "default"))
        return sorted(Subject("ServiceAccount", n, ns) for ns, n in pairs if namespace in ("*", ns))

    def _matching(self, grants: list[Grant], verbs: tuple[str, ...], targets, sub: str = "",
                  allow_names: bool = False) -> list[Grant]:
        out = []
        for g in grants:
            if g.rule.resource_names and not allow_names:
                continue
            for group, resource in targets:
                full = f"{resource}/{sub}" if sub else resource
                if g.scope != "*" and full in CLUSTER_RESOURCES and full not in NAMESPACED_OK_FOR_BIND:
                    continue
                hit = False
                for verb in verbs:
                    names = g.rule.resource_names
                    if g.rule.allows(verb, group, resource, sub, names[0] if names else None):
                        hit = True
                        break
                if hit:
                    out.append(g)
                    break
        return out

    def capabilities(self, subject: Subject) -> list[Capability]:
        if subject not in self._cap_cache:
            self._cap_cache[subject] = self._capabilities(subject)
        return self._cap_cache[subject]

    def _capabilities(self, subject: Subject) -> list[Capability]:
        grants = self.grants_for(subject)
        caps: list[Capability] = []

        def add(rule_id: str, matched: list[Grant], note: str = "", names: tuple[str, ...] = ()) -> None:
            by_scope: dict[str, list[Grant]] = {}
            for g in matched:
                by_scope.setdefault(g.scope, []).append(g)
            if "*" in by_scope:  # cluster-wide subsumes namespaced
                by_scope = {"*": by_scope["*"]}
            for scope in sorted(by_scope):
                caps.append(Capability(rule_id, scope, by_scope[scope], note, names))

        wild = [g for g in grants if "*" in g.rule.resources and not g.rule.resource_names]
        add("RBAC-WILDCARD", wild)
        add("RBAC-SECRETS-READ", self._matching(grants, ("get", "list", "watch"), [("", "secrets")]))
        add("RBAC-CREATE-PODS", self._matching(grants, ("create",), WORKLOAD_CREATE),
            "creating pods lets the subject run as any ServiceAccount in scope and mount its token")
        role_kinds = [(RBAC_GROUP, "roles"), (RBAC_GROUP, "clusterroles")]
        add("RBAC-ESCALATE", self._matching(grants, ("escalate",), role_kinds))
        add("RBAC-BIND", self._matching(grants, ("bind",), role_kinds))
        imp = self._matching(grants, ("impersonate",), [("", "users"), ("", "groups"), ("", "serviceaccounts")],
                             allow_names=True)
        names = tuple(sorted({n for g in imp for n in g.rule.resource_names}))
        add("RBAC-IMPERSONATE", imp, names=names)
        add("RBAC-NODES-PROXY", self._matching(grants, ("get", "create"), [("", "nodes")], sub="proxy"))
        csr_create = self._matching(grants, ("create",), [("certificates.k8s.io", "certificatesigningrequests")])
        csr_approve = self._matching(grants, ("update",), [("certificates.k8s.io", "certificatesigningrequests")],
                                     sub="approval")
        if csr_create and csr_approve:
            add("RBAC-CSR-APPROVE", csr_approve + [g for g in csr_create if g not in csr_approve])
        tok = self._matching(grants, ("create",), [("", "serviceaccounts")], sub="token", allow_names=True)
        add("RBAC-TOKEN-REQUEST", tok, names=tuple(sorted({n for g in tok for n in g.rule.resource_names})))
        add("RBAC-PV-CREATE", self._matching(grants, ("create",), [("", "persistentvolumes")]))
        add("RBAC-WEBHOOK-CONTROL", self._matching(
            grants, ("create", "update", "patch"),
            [("admissionregistration.k8s.io", "validatingwebhookconfigurations"),
             ("admissionregistration.k8s.io", "mutatingwebhookconfigurations")]))
        add("RBAC-NAMESPACE-PATCH", self._matching(grants, ("patch", "update"), [("", "namespaces")]))
        return caps

    def terminal(self, subject: Subject) -> Capability | None:
        """A cluster-level capability that is game over on its own."""
        for cap in self.capabilities(subject):
            if cap.scope != "*":
                continue
            if cap.rule_id == "RBAC-WILDCARD":
                if any("*" in g.rule.verbs and "*" in g.rule.api_groups for g in cap.grants):
                    return cap
                continue
            if cap.rule_id == "RBAC-IMPERSONATE":
                if any(not g.rule.resource_names and ("users" in g.rule.resources or "groups" in g.rule.resources
                                                      or "*" in g.rule.resources) for g in cap.grants):
                    return cap
                continue
            if cap.rule_id in TERMINAL_TEXT:
                return cap
        return None

    def edges(self, subject: Subject) -> list[Edge]:
        """Identities this subject can turn into."""
        grants = self.grants_for(subject)
        out: list[Edge] = []
        seen: set[Subject] = set()

        def push(target: Subject, how: str, grant: Grant) -> None:
            if target != subject and target not in seen:
                seen.add(target)
                out.append(Edge(target, how, grant))

        for g in self._matching(grants, ("create",), WORKLOAD_CREATE):
            for sa in self.known_service_accounts(g.scope):
                push(sa, "can create a pod that runs as", g)
        for g in self._matching(grants, ("create",), [("", "serviceaccounts")], sub="token", allow_names=True):
            for sa in self.known_service_accounts(g.scope):
                if not g.rule.resource_names or sa.name in g.rule.resource_names:
                    push(sa, "can request a token (serviceaccounts/token) for", g)
        for g in self._matching(grants, ("impersonate",), [("", "serviceaccounts")], allow_names=True):
            for sa in self.known_service_accounts(g.scope):
                if not g.rule.resource_names or sa.name in g.rule.resource_names:
                    push(sa, "can impersonate", g)
        for g in self._matching(grants, ("impersonate",), [("", "users"), ("", "groups")], allow_names=True):
            for other in sorted({x.subject for x in self.grants if x.subject.kind in ("User", "Group")}):
                kind_res = "users" if other.kind == "User" else "groups"
                if not g.rule.allows("impersonate", "", kind_res, "", other.name if g.rule.resource_names else None):
                    continue
                push(other, "can impersonate", g)
        for g in self._matching(grants, ("get", "list", "watch"), [("", "secrets")]):
            for (ns, sa_name), secrets in sorted(self.sa_token_secrets.items()):
                if g.scope in ("*", ns):
                    push(Subject("ServiceAccount", sa_name, ns),
                         f"can read legacy token Secret {secrets[0].name} of", g)
        return out

    def escalation_paths(self, start: Subject, max_depth: int = 6) -> list[EscalationPath]:
        """Breadth-first search for the shortest path to each reachable subject holding a terminal capability."""
        paths: list[EscalationPath] = []
        if self.terminal(start) is not None:
            return paths  # already holds a cluster-level capability; paths add nothing
        queue: deque[tuple[Subject, list[Edge]]] = deque([(start, [])])
        visited = {start}
        while queue:
            cur, hops = queue.popleft()
            if hops:
                term = self.terminal(cur)
                if term is not None:
                    paths.append(EscalationPath(start, hops, term, cur))
                    continue  # no need to walk past an identity that already wins
            if len(hops) >= max_depth:
                continue
            for edge in self.edges(cur):
                if edge.target not in visited:
                    visited.add(edge.target)
                    queue.append((edge.target, [*hops, edge]))
        return paths

    # -------------------------------------------------------------- findings

    def findings(self) -> list[Finding]:
        out: list[Finding] = []
        for subject in self.subjects():
            for cap in self.capabilities(subject):
                g = cap.grants[0]
                where = "cluster-wide" if cap.scope == "*" else f"in namespace {cap.scope}"
                names = f" (limited to {', '.join(cap.names)})" if cap.names else ""
                via = "; ".join(sorted({x.explain() for x in cap.grants})[:3])
                note = f". {cap.note}" if cap.note else ""
                msg = f"{subject.id} {_cap_phrase(cap.rule_id)} {where}{names}{note}. Via {via}"
                out.append(Finding(cap.rule_id, msg,
                                   g.rule.source.file, g.rule.line, g.binding.ref, subject.id,
                                   {"scope": cap.scope, "binding_line": g.binding.line,
                                    "binding_file": g.binding.file}))
            for path in self.escalation_paths(subject):
                first = path.hops[0].grant
                steps = " -> ".join([subject.id] + [h.target.id for h in path.hops])
                out.append(Finding("RBAC-ESCALATION-PATH",
                                   f"{steps} reaches {TERMINAL_TEXT.get(path.terminal.rule_id)}",
                                   first.rule.source.file, first.rule.line, first.binding.ref, subject.id,
                                   {"hops": [h.target.id for h in path.hops], "terminal": path.terminal.rule_id,
                                    "explanation": path.explain()}))
        for b in self.bindings:
            for s in b.obj.get("subjects") or []:
                if isinstance(s, dict) and (
                    (s.get("kind") == "Group" and s.get("name") == "system:unauthenticated")
                    or (s.get("kind") == "User" and s.get("name") == "system:anonymous")
                ):
                    out.append(Finding("RBAC-UNAUTHENTICATED",
                                       f"{b.kind} {b.name} grants {dig(b.obj, 'roleRef', 'name')} to "
                                       f"{s.get('kind')} {s.get('name')}",
                                       b.file, line_of(s) or b.line, b.ref, f"{s.get('kind')}:{s.get('name')}"))
        return _dedupe(out)

    def to_dict(self) -> dict:
        subjects = []
        for s in self.subjects():
            caps = self.capabilities(s)
            paths = self.escalation_paths(s)
            grants = self.grants_for(s)
            if not (caps or paths or grants):
                continue
            subjects.append({
                "subject": s.id,
                "roles": sorted({g.role.label for g in grants}),
                "capabilities": [{"rule_id": c.rule_id, "scope": c.scope} for c in caps],
                "escalation_paths": [{"hops": [h.target.id for h in p.hops], "terminal": p.terminal.rule_id,
                                      "explanation": p.explain()} for p in paths],
            })
        return {"subjects": subjects, "notes": self.notes}


CAP_PHRASES = {
    "RBAC-WILDCARD": "has a wildcard rule on all resources",
    "RBAC-SECRETS-READ": "can read Secrets",
    "RBAC-CREATE-PODS": "can create pods or pod-creating workloads",
    "RBAC-ESCALATE": "holds the escalate verb on roles",
    "RBAC-BIND": "holds the bind verb on roles",
    "RBAC-IMPERSONATE": "can impersonate other identities",
    "RBAC-NODES-PROXY": "can reach nodes/proxy (kubelet API)",
    "RBAC-CSR-APPROVE": "can create and approve certificate signing requests",
    "RBAC-TOKEN-REQUEST": "can request service account tokens",
    "RBAC-PV-CREATE": "can create PersistentVolumes",
    "RBAC-WEBHOOK-CONTROL": "can change admission webhook configurations",
    "RBAC-NAMESPACE-PATCH": "can modify Namespace objects",
}


def _cap_phrase(rule_id: str) -> str:
    return CAP_PHRASES.get(rule_id, rule_id)


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: dict[tuple, Finding] = {}
    for f in findings:
        k = (f.rule_id, f.detail, f.extra.get("scope", ""))
        if k not in seen:
            seen[k] = f
    return list(seen.values())
