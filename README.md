# k8s-posture

An offline security auditor for Kubernetes manifests. It reads YAML and JSON files (multi-document files, `List` objects, and `helm template` output saved to disk) and reports:

- **Pod Security Standards**: which profile (privileged, baseline, restricted) each pod meets, and which controls fail, field by field.
- **RBAC**: a subject to role to permission graph with wildcards and aggregated ClusterRoles resolved, risky capabilities, and escalation paths from one identity to another, each hop explained.
- **NetworkPolicy reachability**: "can A reach B on port P?" with the policies responsible, plus a namespace to namespace matrix.
- **Workload hygiene**: floating image tags and missing digests, missing requests and limits, hostPath mounts, service account token automount, secret-looking env literals (names only), LoadBalancer and NodePort Services, Ingress hosts without TLS.

It never talks to a cluster, never needs a kubeconfig and never reads `~/.kube`. Output is text, JSON, SARIF 2.1.0, or a self-contained HTML report.

![Overview](docs/overview.png)

## Install

```
pip install -e ".[dev]"     # or: pip install .
```

Python 3.11 or newer. The only runtime dependency is **PyYAML**. Kubernetes manifests are YAML, the standard library has no YAML parser, and PyYAML's event API is what makes line tracking possible: the loader subclasses `SafeLoader` so every mapping remembers the line it starts on and the line of each key. Everything else is standard library.

## Usage

```
k8s-posture scan manifests/                       # text report, every check
k8s-posture scan manifests/ -f sarif -o out/k8s.sarif
k8s-posture scan manifests/ -f html -o out/report.html
k8s-posture scan rendered.yaml --min-severity high --fail-on critical

k8s-posture pss manifests/                        # profile met per pod
k8s-posture rbac manifests/                       # risky subjects and paths
k8s-posture rbac manifests/ --subject sa:ci/runner
k8s-posture rbac manifests/ --subject system:serviceaccount:ci:runner -f json
k8s-posture reach manifests/ --from shop/web --to shop/db --port 5432
k8s-posture reach manifests/ --from 203.0.113.9 --to shop/Deployment/api --port 443
k8s-posture matrix manifests/

k8s-posture generate --seed 1 --out demo          # synthetic manifests + truth.json
k8s-posture eval --seeds 1 2 3                    # precision/recall against the truth
k8s-posture rules                                 # every rule id
```

Inputs are files or directories; directories are searched for `.yaml`, `.yml` and `.json`, sorted, so output order is stable on Windows and Linux. Paths in reports are relative and use forward slashes. Objects without `metadata.namespace` are placed in `--namespace` (default `default`), which matches how `helm template` output is usually applied.

Exit codes: `scan` returns 1 when `--fail-on` matches; `reach` returns 0 for yes, 3 for no; 2 means bad input.

Example RBAC path, from `k8s-posture rbac demo/manifests --subject user:viewer-jade` on generated data:

```
escalation paths (1):
  path 1:
    User:viewer-jade can read legacy token Secret metrics-agent-token of ServiceAccount:infra-umber/metrics-agent
      [RoleBinding infra-secret-reader -> Role infra-umber/infra-secret-reader: verbs=get groups=core resources=secrets in namespace infra-umber]
    ServiceAccount:infra-umber/metrics-agent then holds nodes/proxy, which allows exec into any pod through the kubelet
      [ClusterRoleBinding node-debug -> ClusterRole node-debug: verbs=get groups=core resources=nodes/proxy cluster-wide]
```

## What each part follows

| Part | Source page (Kubernetes docs) | Version read |
|---|---|---|
| Pod Security Standards | Pod Security Standards, https://kubernetes.io/docs/concepts/security/pod-security-standards/ | v1.37 docs, page last modified 2026-10-16 |
| RBAC risks | Role Based Access Control Good Practices, https://kubernetes.io/docs/concepts/security/rbac-good-practices/ | v1.37 docs, page last modified 2026-08-18 |
| Aggregated ClusterRoles, bind/escalate rules | Using RBAC Authorization, https://kubernetes.io/docs/reference/access-authn-authz/rbac/ | v1.37 docs |
| NetworkPolicy | Network Policies, https://kubernetes.io/docs/concepts/services-networking/network-policies/ | v1.37 docs, page last modified 2026-04-14 |

**Pod Security Standards** (`src/k8s_posture/pss.py`). Each control is one function with the documented restricted fields and allowed values in a comment beside the check. Baseline: HostProcess, Host Namespaces, Privileged Containers, Capabilities, HostPath Volumes, Host Ports, Host Probes / Lifecycle Hooks, AppArmor (field and beta annotation), SELinux, /proc Mount Type, Seccomp, Sysctls (the safe list includes the 1.37 additions). Restricted: Volume Types, Privilege Escalation, Running as Non-root, Running as Non-root user, Seccomp, Capabilities. Privilege Escalation, restricted Seccomp and restricted Capabilities are skipped when `spec.os.name` is `windows`, as the page says. Host Ports treats any non-zero `hostPort` as failing (the "known list" option is not supported by built-in admission either). The PSS version is pinned to the page revision above and is printed in every report.

**RBAC** (`src/k8s_posture/rbac.py`). Aggregated ClusterRoles take their rules from every ClusterRole whose labels match a `clusterRoleSelectors` entry (`matchLabels` and `matchExpressions`), iterated to a fixed point; hand-written rules on an aggregated role are ignored, because the control plane overwrites them. Wildcards are resolved for verbs, API groups and resources (`*` and `*/subresource`). A RoleBinding cannot grant cluster-scoped resources (nodes, persistentvolumes, CSRs, webhook configurations). Service accounts inherit bindings to `system:serviceaccounts`, `system:serviceaccounts:<ns>` and `system:authenticated`.

Flagged capabilities: wildcard on all resources, Secret get/list/watch, creating pods or pod-creating workloads, `escalate`, `bind`, `impersonate`, `nodes/proxy` (get is enough), CSR create plus `certificatesigningrequests/approval`, `serviceaccounts/token`, PersistentVolume creation, admission webhook control, Namespace patch, and bindings to `system:unauthenticated`. Rules restricted by `resourceNames` are not flagged, except impersonate and token request, which are flagged with the names listed (the documented role-grantor pattern stays quiet).

Escalation edges: creating pods in a namespace lets a subject become any ServiceAccount there; `serviceaccounts/token` and impersonation reach the named accounts; reading Secrets reaches accounts whose legacy token Secret is in the inputs. A breadth-first search finds the shortest path from each subject to an identity holding a cluster-level capability (cluster-admin wildcard, cluster-wide escalate or bind, unrestricted user/group impersonation, CSR approval, nodes/proxy, cluster-wide Secret read, webhook control).

**NetworkPolicy** (`src/k8s_posture/netpol.py`). A pod is non-isolated for a direction until a policy selects it with that direction in `policyTypes`. Omitted `policyTypes` means Ingress, plus Egress if the policy has egress rules. Policies are additive, and a connection needs the source's egress and the destination's ingress. `podSelector` alone means the policy's namespace; `namespaceSelector` and `podSelector` in one element are ANDed, in two elements ORed. `ipBlock` matches IPs in `cidr` minus each `except`; pod IPs are unknown offline, so pods never match an `ipBlock`. Named ports resolve against the destination pod. `endPort` ranges are supported. Namespaces get the `kubernetes.io/metadata.name` label automatically. A pod can always reach itself.

## Evaluation

> The data is synthetic. One author wrote both the generator and the auditor, so these numbers measure internal consistency, not accuracy on real clusters.

`k8s-posture generate` writes invented apps (word pairs such as `cedar-cron`), hosts under `example.com` and images on `registry.example.com`. Each seed has 4 namespaces of 5 to 7 workloads spread across all seven workload kinds, multi-document files, a helm-style file with `# Source:` comments, a `List` file and a JSON `List`. Every seeded violation appears at least once per seed; look-alikes that must not fire (`NET_BIND_SERVICE`, `Localhost` seccomp, a safe sysctl, a Windows pod, a `secretKeyRef` env var, `TOKEN_TTL`, a registry with a port) are mixed in. The RBAC part seeds fifteen scenarios, including three multi-hop escalation paths and an aggregated ClusterRole. The expected findings come from a hand-written table in `generate.py`; the generator never calls the auditor. Hardened sets (same structure, every workload restricted, RBAC limited to read-only roles, the role-grantor pattern and an aggregated viewer role) must produce zero findings.

The NetworkPolicy conformance set (`src/k8s_posture/conformance.py`) is written by hand from the examples on the Network Policies page: `test-network-policy` (including `ipBlock` with `except`), the five default policies, the combined versus separate selector example, `endPort`, `matchExpressions` across namespaces, the `policyTypes` default and `kubernetes.io/metadata.name`. The one edit: the page's combined-selector label value is replaced with `example-team`.

Output of `k8s-posture eval --seeds 1 2 3`:

Seeds: 1, 2, 3

| Rule | Category | TP | FP | FN | Precision | Recall |
|---|---|---:|---:|---:|---:|---:|
| IMG-LATEST | image | 9 | 0 | 0 | 1.000 | 1.000 |
| IMG-NO-DIGEST | image | 14 | 0 | 0 | 1.000 | 1.000 |
| INGRESS-NO-TLS | network | 6 | 0 | 0 | 1.000 | 1.000 |
| PSS-APPARMOR | pss-baseline | 7 | 0 | 0 | 1.000 | 1.000 |
| PSS-CAPABILITIES-BASELINE | pss-baseline | 7 | 0 | 0 | 1.000 | 1.000 |
| PSS-CAPABILITIES-RESTRICTED | pss-restricted | 15 | 0 | 0 | 1.000 | 1.000 |
| PSS-HOST-NAMESPACES | pss-baseline | 10 | 0 | 0 | 1.000 | 1.000 |
| PSS-HOST-PORTS | pss-baseline | 5 | 0 | 0 | 1.000 | 1.000 |
| PSS-HOST-PROBES | pss-baseline | 3 | 0 | 0 | 1.000 | 1.000 |
| PSS-HOST-PROCESS | pss-baseline | 5 | 0 | 0 | 1.000 | 1.000 |
| PSS-HOSTPATH-VOLUMES | pss-baseline | 3 | 0 | 0 | 1.000 | 1.000 |
| PSS-PRIVILEGE-ESCALATION | pss-restricted | 7 | 0 | 0 | 1.000 | 1.000 |
| PSS-PRIVILEGED | pss-baseline | 4 | 0 | 0 | 1.000 | 1.000 |
| PSS-PROC-MOUNT | pss-baseline | 5 | 0 | 0 | 1.000 | 1.000 |
| PSS-RUN-AS-NON-ROOT | pss-restricted | 7 | 0 | 0 | 1.000 | 1.000 |
| PSS-RUN-AS-USER | pss-restricted | 3 | 0 | 0 | 1.000 | 1.000 |
| PSS-SECCOMP-BASELINE | pss-baseline | 3 | 0 | 0 | 1.000 | 1.000 |
| PSS-SECCOMP-RESTRICTED | pss-restricted | 8 | 0 | 0 | 1.000 | 1.000 |
| PSS-SELINUX | pss-baseline | 6 | 0 | 0 | 1.000 | 1.000 |
| PSS-SYSCTLS | pss-baseline | 3 | 0 | 0 | 1.000 | 1.000 |
| PSS-VOLUME-TYPES | pss-restricted | 7 | 0 | 0 | 1.000 | 1.000 |
| RBAC-BIND | rbac | 9 | 0 | 0 | 1.000 | 1.000 |
| RBAC-CREATE-PODS | rbac | 9 | 0 | 0 | 1.000 | 1.000 |
| RBAC-CSR-APPROVE | rbac | 6 | 0 | 0 | 1.000 | 1.000 |
| RBAC-ESCALATE | rbac | 9 | 0 | 0 | 1.000 | 1.000 |
| RBAC-ESCALATION-PATH | rbac | 9 | 0 | 0 | 1.000 | 1.000 |
| RBAC-IMPERSONATE | rbac | 9 | 0 | 0 | 1.000 | 1.000 |
| RBAC-NAMESPACE-PATCH | rbac | 9 | 0 | 0 | 1.000 | 1.000 |
| RBAC-NODES-PROXY | rbac | 6 | 0 | 0 | 1.000 | 1.000 |
| RBAC-PV-CREATE | rbac | 6 | 0 | 0 | 1.000 | 1.000 |
| RBAC-SECRETS-READ | rbac | 17 | 0 | 0 | 1.000 | 1.000 |
| RBAC-TOKEN-REQUEST | rbac | 9 | 0 | 0 | 1.000 | 1.000 |
| RBAC-UNAUTHENTICATED | rbac | 3 | 0 | 0 | 1.000 | 1.000 |
| RBAC-WEBHOOK-CONTROL | rbac | 6 | 0 | 0 | 1.000 | 1.000 |
| RBAC-WILDCARD | rbac | 6 | 0 | 0 | 1.000 | 1.000 |
| RES-MISSING-LIMITS | resources | 4 | 0 | 0 | 1.000 | 1.000 |
| RES-MISSING-REQUESTS | resources | 7 | 0 | 0 | 1.000 | 1.000 |
| SA-AUTOMOUNT | serviceaccount | 3 | 0 | 0 | 1.000 | 1.000 |
| SECRET-ENV-LITERAL | secrets | 5 | 0 | 0 | 1.000 | 1.000 |
| SVC-EXPOSED | network | 24 | 0 | 0 | 1.000 | 1.000 |
| VOL-HOSTPATH | volumes | 3 | 0 | 0 | 1.000 | 1.000 |
| **all** | | 296 | 0 | 0 | 1.000 | 1.000 |

PSS level per pod (privileged / baseline / restricted) matched truth: 74/74

| Seed | Vulnerable resources | Pods | Expected | Reported | Hardened resources | Hardened pods | Hardened FPs | Hardened pods not restricted |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 130 | 22 | 93 | 93 | 98 | 23 | 0 | 0 |
| 2 | 148 | 28 | 105 | 105 | 95 | 22 | 0 | 0 |
| 3 | 134 | 24 | 98 | 98 | 98 | 23 | 0 | 0 |

NetworkPolicy conformance (cases from the documented examples): 49/49 passed

## Limits

- **No admission webhooks, no runtime state.** Mutating webhooks, defaulting by the API server, LimitRanges, Pod Security Admission namespace labels and running controllers are not applied. What is audited is what is in the files.
- **PSS version pinned** to the v1.37 page revision above. Older clusters may accept fewer sysctls or lack the probe-host control (v1.34+).
- **No CRDs beyond basic passthrough.** Custom resources load and appear in counts, but are not unwrapped; a CRD that embeds a pod template (operators, Argo Rollouts and similar) is not checked.
- **RBAC** knows only the identities in the inputs. Groups from an authenticator other than the service account groups are unknown, built-in ClusterRoles (`cluster-admin`, `edit`, ...) are not assumed unless their manifests are included, and `system:masters` membership cannot be seen. Escalation edges cover pod creation, token requests, impersonation and legacy token Secrets; other routes (mounting a hostPath, exec into an existing pod, editing a workload that runs as a stronger account) are reported as capabilities but not walked as edges.
- **NetworkPolicy** results assume a plugin that enforces NetworkPolicy. Node-originated traffic (always allowed) is not modelled, `hostNetwork` pods are treated like other pods (the docs call this undefined), pod IPs are unknown so `ipBlock` only matches the IP endpoints you ask about, and Services, ClusterIP rewriting and AdminNetworkPolicy are out of scope. The matrix probes declared ports, every numeric port a policy names and one unnamed port.
- **Secret env heuristic** matches variable names (PASSWORD, TOKEN, API_KEY and similar) with a literal `value`. It never prints values and will miss secrets with innocent names.

## Development

```
pip install -e ".[dev]"
python -m ruff check .
python -m pytest -q
```

Tests write only to pytest's `tmp_path`. `pyproject.toml` sets `pythonpath = ["src"]`, so the tests also run without an install. CI runs ruff then pytest on ubuntu-latest and windows-latest with Python 3.11 and 3.14.

Screenshots in `docs/` are headless Edge captures of `docs/example-report.html`, the report for `k8s-posture generate --seed 1`.

| | |
|---|---|
| ![RBAC](docs/rbac.png) | ![RBAC, dark](docs/rbac-dark.png) |
| ![Network](docs/network.png) | ![Pods](docs/pods.png) |

## Related projects

- [dockerfile-lint](https://github.com/chasebuilds/dockerfile-lint): offline Dockerfile and .dockerignore security linter
- [tf-plan-lint](https://github.com/chasebuilds/tf-plan-lint): offline Terraform plan JSON security and change-risk auditor

## License

MIT, see `LICENSE`.
