"""Hand-written NetworkPolicy reachability conformance set.

Every policy below is one of the examples on the Kubernetes "Network Policies"
concept page (v1.37 docs, last modified 2026-04-14), copied in structure. The only
edit: the page's combined-selector example uses a person-style label value; here it
is "example-team". Pods and namespaces are invented so each documented sentence
can be tested as a yes/no question.
"""

from __future__ import annotations

from dataclasses import dataclass

from .loader import LoadResult, load_text, pod_views
from .netpol import NetModel

NAMESPACES = """
apiVersion: v1
kind: Namespace
metadata: {name: default}
---
apiVersion: v1
kind: Namespace
metadata: {name: myproject-ns, labels: {project: myproject}}
---
apiVersion: v1
kind: Namespace
metadata: {name: other}
---
apiVersion: v1
kind: Namespace
metadata: {name: team-ns, labels: {user: example-team}}
---
apiVersion: v1
kind: Namespace
metadata: {name: frontend, labels: {namespace: frontend}}
---
apiVersion: v1
kind: Namespace
metadata: {name: backend, labels: {namespace: backend}}
---
apiVersion: v1
kind: Namespace
metadata: {name: batch, labels: {namespace: batch}}
"""


def _pod(ns: str, name: str, labels: dict[str, str], port: int = 80) -> str:
    lab = ", ".join(f"{k}: {v}" for k, v in labels.items())
    return (f"apiVersion: v1\nkind: Pod\nmetadata: {{name: {name}, namespace: {ns}, labels: {{{lab}}}}}\n"
            f"spec:\n  containers:\n  - name: c\n    image: registry.example.com/demo@sha256:{'0' * 64}\n"
            f"    ports: [{{containerPort: {port}, name: main}}]\n")


# The main example from the page: "test-network-policy".
TEST_NETWORK_POLICY = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: test-network-policy
  namespace: default
spec:
  podSelector:
    matchLabels:
      role: db
  policyTypes:
  - Ingress
  - Egress
  ingress:
  - from:
    - ipBlock:
        cidr: 172.17.0.0/16
        except:
        - 172.17.1.0/24
    - namespaceSelector:
        matchLabels:
          project: myproject
    - podSelector:
        matchLabels:
          role: frontend
    ports:
    - protocol: TCP
      port: 6379
  egress:
  - to:
    - ipBlock:
        cidr: 10.0.0.0/24
    ports:
    - protocol: TCP
      port: 5978
"""

DEFAULT_DENY_INGRESS = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-ingress
  namespace: {ns}
spec:
  podSelector: {{}}
  policyTypes:
  - Ingress
"""

ALLOW_ALL_INGRESS = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-all-ingress
  namespace: {ns}
spec:
  podSelector: {{}}
  ingress:
  - {{}}
  policyTypes:
  - Ingress
"""

DEFAULT_DENY_EGRESS = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-egress
  namespace: {ns}
spec:
  podSelector: {{}}
  policyTypes:
  - Egress
"""

ALLOW_ALL_EGRESS = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-all-egress
  namespace: {ns}
spec:
  podSelector: {{}}
  egress:
  - {{}}
  policyTypes:
  - Egress
"""

DEFAULT_DENY_ALL = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: {ns}
spec:
  podSelector: {{}}
  policyTypes:
  - Ingress
  - Egress
"""

COMBINED_SELECTOR = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: combined
  namespace: {ns}
spec:
  podSelector: {{}}
  ingress:
  - from:
    - namespaceSelector:
        matchLabels:
          user: example-team
      podSelector:
        matchLabels:
          role: client
"""

SEPARATE_SELECTORS = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: separate
  namespace: {ns}
spec:
  podSelector: {{}}
  ingress:
  - from:
    - namespaceSelector:
        matchLabels:
          user: example-team
    - podSelector:
        matchLabels:
          role: client
"""

MULTI_PORT_EGRESS = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: multi-port-egress
  namespace: default
spec:
  podSelector:
    matchLabels:
      role: db
  policyTypes:
    - Egress
  egress:
    - to:
        - ipBlock:
            cidr: 10.0.0.0/24
      ports:
        - protocol: TCP
          port: 32000
          endPort: 32768
"""

EGRESS_NAMESPACES = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: egress-namespaces
  namespace: default
spec:
  podSelector:
    matchLabels:
      app: myapp
  policyTypes:
  - Egress
  egress:
  - to:
    - namespaceSelector:
        matchExpressions:
        - key: namespace
          operator: In
          values: ["frontend", "backend"]
"""

# Not a page example: a policy with egress rules and no policyTypes, to test the documented default
# ("Ingress will always be set and Egress will be set if the NetworkPolicy has any egress rules").
EGRESS_ONLY_NO_TYPES = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: egress-rules-no-types
  namespace: {ns}
spec:
  podSelector:
    matchLabels:
      role: api
  egress:
  - to:
    - podSelector:
        matchLabels:
          role: cache
"""

# Uses the immutable kubernetes.io/metadata.name namespace label described on the page.
BY_NAMESPACE_NAME = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: from-batch-by-name
  namespace: {ns}
spec:
  podSelector: {{}}
  policyTypes: [Ingress]
  ingress:
  - from:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: batch
"""


@dataclass(frozen=True)
class Case:
    scenario: str
    src: str
    dst: str
    port: int
    protocol: str
    expect: bool
    claim: str  # the documented sentence being tested, paraphrased


def _scenario_docs() -> dict[str, list[str]]:
    base_pods = [
        _pod("default", "db", {"role": "db"}, 6379),
        _pod("default", "frontend", {"role": "frontend"}),
        _pod("default", "backend", {"role": "backend"}),
        _pod("myproject-ns", "worker", {"role": "worker"}),
        _pod("other", "frontend", {"role": "frontend"}),
    ]
    iso = [_pod("iso", "a", {"app": "a"}), _pod("iso", "b", {"app": "b"}), _pod("peer", "c", {"app": "c"})]
    sel = [_pod("sel", "target", {"app": "target"}), _pod("sel", "client", {"role": "client"}),
           _pod("team-ns", "client", {"role": "client"}), _pod("team-ns", "other", {"role": "other"}),
           _pod("other", "client", {"role": "client"})]
    ns_pods = [_pod("default", "myapp", {"app": "myapp"}), _pod("frontend", "web", {"app": "web"}),
               _pod("backend", "svc", {"app": "svc"}), _pod("batch", "job", {"app": "job"})]
    types = [_pod("t", "api", {"role": "api"}), _pod("t", "cache", {"role": "cache"}),
             _pod("t", "other", {"role": "other"})]
    return {
        "test-network-policy": base_pods + [TEST_NETWORK_POLICY],
        "default-deny-ingress": iso + [DEFAULT_DENY_INGRESS.format(ns="iso")],
        "deny-plus-allow-all-ingress": iso + [DEFAULT_DENY_INGRESS.format(ns="iso"),
                                              ALLOW_ALL_INGRESS.format(ns="iso")],
        "default-deny-egress": iso + [DEFAULT_DENY_EGRESS.format(ns="iso")],
        "deny-plus-allow-all-egress": iso + [DEFAULT_DENY_EGRESS.format(ns="iso"), ALLOW_ALL_EGRESS.format(ns="iso")],
        "default-deny-all": iso + [DEFAULT_DENY_ALL.format(ns="iso")],
        "combined-selector": sel + [COMBINED_SELECTOR.format(ns="sel")],
        "separate-selectors": sel + [SEPARATE_SELECTORS.format(ns="sel")],
        "multi-port-egress": base_pods + [MULTI_PORT_EGRESS],
        "egress-namespaces": ns_pods + [EGRESS_NAMESPACES],
        "policytypes-default": types + [EGRESS_ONLY_NO_TYPES.format(ns="t")],
        "namespace-by-name": ns_pods + [BY_NAMESPACE_NAME.format(ns="backend")],
        "no-policy": base_pods,
    }


C = Case
CASES: list[Case] = [
    C("no-policy", "default/frontend", "default/db", 6379, "TCP", True, "no policies: all traffic allowed"),
    C("no-policy", "other/frontend", "default/backend", 1234, "TCP", True, "no policies: all traffic allowed"),
    C("test-network-policy", "default/frontend", "default/db", 6379, "TCP", True,
      "role=frontend pods in default may reach role=db on TCP 6379"),
    C("test-network-policy", "default/frontend", "default/db", 6380, "TCP", False,
      "only TCP 6379 is allowed into role=db"),
    C("test-network-policy", "default/frontend", "default/db", 6379, "UDP", False, "the port rule is TCP only"),
    C("test-network-policy", "myproject-ns/worker", "default/db", 6379, "TCP", True,
      "any pod in a namespace labelled project=myproject may reach role=db"),
    C("test-network-policy", "other/frontend", "default/db", 6379, "TCP", False,
      "a bare podSelector only selects pods in the policy's own namespace"),
    C("test-network-policy", "default/backend", "default/db", 6379, "TCP", False,
      "role=db is isolated for ingress, backend is not in any from entry"),
    C("test-network-policy", "172.17.0.5", "default/db", 6379, "TCP", True, "172.17.0.0-172.17.0.255 is allowed"),
    C("test-network-policy", "172.17.1.5", "default/db", 6379, "TCP", False, "172.17.1.0/24 is in except"),
    C("test-network-policy", "172.17.2.9", "default/db", 6379, "TCP", True, "172.17.2.0-172.17.255.255 is allowed"),
    C("test-network-policy", "172.18.0.1", "default/db", 6379, "TCP", False, "outside 172.17.0.0/16"),
    C("test-network-policy", "default/db", "10.0.0.7", 5978, "TCP", True, "role=db may reach 10.0.0.0/24 on 5978"),
    C("test-network-policy", "default/db", "10.0.0.7", 5979, "TCP", False, "egress allows only TCP 5978"),
    C("test-network-policy", "default/db", "10.0.1.7", 5978, "TCP", False, "egress allows only 10.0.0.0/24"),
    C("test-network-policy", "default/db", "default/frontend", 80, "TCP", False,
      "role=db is isolated for egress; pods are not in the egress ipBlock"),
    C("test-network-policy", "default/frontend", "default/backend", 80, "TCP", True,
      "pods not selected by any policy stay non-isolated"),
    C("test-network-policy", "default/db", "default/db", 9999, "TCP", True, "a pod cannot block access to itself"),
    C("default-deny-ingress", "iso/a", "iso/b", 80, "TCP", False, "default deny ingress isolates every pod"),
    C("default-deny-ingress", "peer/c", "iso/a", 80, "TCP", False, "default deny ingress blocks other namespaces"),
    C("default-deny-ingress", "iso/a", "peer/c", 80, "TCP", True, "default deny ingress does not affect egress"),
    C("deny-plus-allow-all-ingress", "peer/c", "iso/a", 80, "TCP", True,
      "with allow-all-ingress no other policy can deny incoming connections"),
    C("default-deny-egress", "iso/a", "peer/c", 80, "TCP", False, "default deny egress blocks all egress"),
    C("default-deny-egress", "iso/a", "iso/b", 80, "TCP", False, "default deny egress blocks same-namespace too"),
    C("default-deny-egress", "peer/c", "iso/a", 80, "TCP", True, "default deny egress does not change ingress"),
    C("deny-plus-allow-all-egress", "iso/a", "peer/c", 443, "TCP", True,
      "with allow-all-egress no other policy can deny outgoing connections"),
    C("default-deny-all", "iso/a", "iso/b", 80, "TCP", False, "default deny all blocks pod to pod"),
    C("default-deny-all", "peer/c", "iso/a", 80, "TCP", False, "default deny all blocks ingress"),
    C("default-deny-all", "iso/a", "peer/c", 80, "TCP", False, "default deny all blocks egress"),
    C("default-deny-all", "iso/a", "iso/a", 80, "TCP", True, "a pod cannot block access to itself"),
    C("combined-selector", "team-ns/client", "sel/target", 80, "TCP", True,
      "one from element with both selectors: role=client pods in user=example-team namespaces"),
    C("combined-selector", "sel/client", "sel/target", 80, "TCP", False,
      "combined element: a local role=client pod is not in a user=example-team namespace"),
    C("combined-selector", "team-ns/other", "sel/target", 80, "TCP", False,
      "combined element: pod must also match role=client"),
    C("separate-selectors", "team-ns/client", "sel/target", 80, "TCP", True, "two elements are ORed"),
    C("separate-selectors", "sel/client", "sel/target", 80, "TCP", True,
      "two elements: role=client in the local namespace is allowed"),
    C("separate-selectors", "team-ns/other", "sel/target", 80, "TCP", True,
      "two elements: any pod in a user=example-team namespace is allowed"),
    C("separate-selectors", "other/client", "sel/target", 80, "TCP", False,
      "two elements: role=client in another unlabelled namespace is not allowed"),
    C("multi-port-egress", "default/db", "10.0.0.9", 32000, "TCP", True, "endPort range includes port"),
    C("multi-port-egress", "default/db", "10.0.0.9", 32768, "TCP", True, "endPort range includes endPort"),
    C("multi-port-egress", "default/db", "10.0.0.9", 32769, "TCP", False, "above endPort"),
    C("multi-port-egress", "default/db", "10.0.0.9", 31999, "TCP", False, "below port"),
    C("egress-namespaces", "default/myapp", "frontend/web", 80, "TCP", True, "matchExpressions In selects frontend"),
    C("egress-namespaces", "default/myapp", "backend/svc", 80, "TCP", True, "matchExpressions In selects backend"),
    C("egress-namespaces", "default/myapp", "batch/job", 80, "TCP", False, "batch is not in the In list"),
    C("policytypes-default", "t/other", "t/api", 80, "TCP", False,
      "no policyTypes: Ingress is always set, so role=api is isolated for ingress"),
    C("policytypes-default", "t/api", "t/cache", 80, "TCP", True, "egress rule allows role=cache"),
    C("policytypes-default", "t/api", "t/other", 80, "TCP", False,
      "Egress is set because the policy has egress rules"),
    C("namespace-by-name", "batch/job", "backend/svc", 80, "TCP", True,
      "kubernetes.io/metadata.name selects a namespace by its name"),
    C("namespace-by-name", "frontend/web", "backend/svc", 80, "TCP", False, "other namespaces do not match"),
]


def build(scenario: str) -> NetModel:
    docs = _scenario_docs()[scenario]
    load = LoadResult()
    load_text(NAMESPACES, "conformance/namespaces.yaml", result=load)
    for i, text in enumerate(docs):
        load_text(text, f"conformance/{scenario}-{i}.yaml", result=load)
    return NetModel(load.resources, pod_views(load.resources))


def run() -> list[tuple[Case, bool, list[str]]]:
    """Return (case, passed, explanation) for every case."""
    models: dict[str, NetModel] = {}
    out = []
    for case in CASES:
        model = models.setdefault(case.scenario, build(case.scenario))
        verdict = model.check(model.find(case.src), model.find(case.dst), case.port, case.protocol)
        out.append((case, verdict.allowed == case.expect, verdict.explain()))
    return out
