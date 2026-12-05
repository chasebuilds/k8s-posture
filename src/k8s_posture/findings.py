"""Finding model and the rule catalog shared by every check and output format."""

from __future__ import annotations

from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # low=0 ... critical=3


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    category: str
    help: str


def _r(rule_id: str, title: str, severity: str, category: str, help_text: str) -> Rule:
    return Rule(rule_id, title, severity, category, help_text)


RULES: dict[str, Rule] = {
    r.id: r
    for r in [
        # Pod Security Standards, baseline profile
        _r("PSS-HOST-PROCESS", "Windows HostProcess container", "high", "pss-baseline",
           "windowsOptions.hostProcess must be undefined or false."),
        _r("PSS-HOST-NAMESPACES", "Host namespaces shared", "high", "pss-baseline",
           "hostNetwork, hostPID and hostIPC must be undefined or false."),
        _r("PSS-PRIVILEGED", "Privileged container", "high", "pss-baseline",
           "securityContext.privileged must be undefined or false."),
        _r("PSS-CAPABILITIES-BASELINE", "Capability outside the baseline allow list", "high", "pss-baseline",
           "capabilities.add may only contain AUDIT_WRITE, CHOWN, DAC_OVERRIDE, FOWNER, FSETID, KILL, MKNOD, "
           "NET_BIND_SERVICE, SETFCAP, SETGID, SETPCAP, SETUID, SYS_CHROOT."),
        _r("PSS-HOSTPATH-VOLUMES", "hostPath volume", "high", "pss-baseline",
           "spec.volumes[*].hostPath must be undefined."),
        _r("PSS-HOST-PORTS", "hostPort set", "high", "pss-baseline",
           "ports[*].hostPort must be undefined or 0 (known lists are not supported by built-in admission)."),
        _r("PSS-HOST-PROBES", "Host field in probe or lifecycle hook", "high", "pss-baseline",
           "httpGet.host and tcpSocket.host in probes and lifecycle hooks must be undefined or empty."),
        _r("PSS-APPARMOR", "AppArmor profile overridden", "high", "pss-baseline",
           "appArmorProfile.type must be undefined, RuntimeDefault or Localhost; the beta annotation must be "
           "runtime/default or localhost/*."),
        _r("PSS-SELINUX", "Custom SELinux options", "high", "pss-baseline",
           "seLinuxOptions.type must be empty or a container_* type; user and role must be empty."),
        _r("PSS-PROC-MOUNT", "Unmasked /proc mount", "high", "pss-baseline",
           "securityContext.procMount must be undefined or Default."),
        _r("PSS-SECCOMP-BASELINE", "Seccomp set to an unsupported profile", "high", "pss-baseline",
           "seccompProfile.type must be undefined, RuntimeDefault or Localhost."),
        _r("PSS-SYSCTLS", "Unsafe sysctl", "high", "pss-baseline",
           "spec.securityContext.sysctls[*].name must be in the documented safe set."),
        # Pod Security Standards, restricted profile
        _r("PSS-VOLUME-TYPES", "Volume type not allowed by restricted", "medium", "pss-restricted",
           "Each volume must be configMap, csi, downwardAPI, emptyDir, ephemeral, persistentVolumeClaim, projected "
           "or secret."),
        _r("PSS-PRIVILEGE-ESCALATION", "allowPrivilegeEscalation not false", "medium", "pss-restricted",
           "Every container must set securityContext.allowPrivilegeEscalation: false (Linux pods)."),
        _r("PSS-RUN-AS-NON-ROOT", "runAsNonRoot not required", "medium", "pss-restricted",
           "runAsNonRoot must be true at pod level or on every container, and never false."),
        _r("PSS-RUN-AS-USER", "runAsUser is 0", "medium", "pss-restricted",
           "runAsUser must be undefined or non-zero."),
        _r("PSS-SECCOMP-RESTRICTED", "Seccomp profile not set", "medium", "pss-restricted",
           "seccompProfile.type must be RuntimeDefault or Localhost for every container (Linux pods)."),
        _r("PSS-CAPABILITIES-RESTRICTED", "Capabilities not dropped", "medium", "pss-restricted",
           "Containers must drop ALL and may add back only NET_BIND_SERVICE (Linux pods)."),
        # Workload hygiene
        _r("IMG-LATEST", "Image uses :latest or no tag", "medium", "image",
           "Pin a version tag and, better, a digest."),
        _r("IMG-NO-DIGEST", "Image not pinned by digest", "low", "image",
           "Reference images as name@sha256:<digest> so the bytes cannot change under the tag."),
        _r("RES-MISSING-REQUESTS", "Missing CPU or memory request", "low", "resources",
           "Set resources.requests.cpu and resources.requests.memory."),
        _r("RES-MISSING-LIMITS", "Missing CPU or memory limit", "low", "resources",
           "Set resources.limits.cpu and resources.limits.memory."),
        _r("VOL-HOSTPATH", "hostPath mount", "high", "volumes",
           "hostPath gives the pod the node's filesystem. Use a PVC or emptyDir."),
        _r("SA-AUTOMOUNT", "Service account token automounted", "low", "serviceaccount",
           "Neither the pod nor its ServiceAccount sets automountServiceAccountToken: false, so the API token "
           "is mounted by default."),
        _r("SECRET-ENV-LITERAL", "Secret-looking env var set as a literal", "high", "secrets",
           "Env vars named like credentials should use valueFrom.secretKeyRef. The value is never printed."),
        _r("SVC-EXPOSED", "Service exposed outside the cluster", "medium", "network",
           "type LoadBalancer or NodePort opens the service beyond the cluster network."),
        _r("INGRESS-NO-TLS", "Ingress host without TLS", "medium", "network",
           "Add a spec.tls entry that covers every host."),
        # RBAC (from the Kubernetes RBAC good practices page)
        _r("RBAC-WILDCARD", "Wildcard on all resources", "critical", "rbac",
           "resources: ['*'] grants every current and future resource type."),
        _r("RBAC-SECRETS-READ", "Can read Secrets", "high", "rbac",
           "get, list or watch on secrets reveals Secret contents."),
        _r("RBAC-CREATE-PODS", "Can create pods or workloads", "medium", "rbac",
           "Creating pods implies running as any ServiceAccount in the namespace and mounting its token."),
        _r("RBAC-ESCALATE", "escalate verb on roles", "high", "rbac",
           "escalate lets the subject write roles with rights it does not hold."),
        _r("RBAC-BIND", "bind verb on roles", "high", "rbac",
           "bind lets the subject create bindings to roles with rights it does not hold."),
        _r("RBAC-IMPERSONATE", "impersonate verb", "high", "rbac",
           "impersonate lets the subject act as other users, groups or service accounts."),
        _r("RBAC-NODES-PROXY", "Access to nodes/proxy", "high", "rbac",
           "nodes/proxy reaches the kubelet API (exec into pods), bypassing audit and admission. get is enough."),
        _r("RBAC-CSR-APPROVE", "Can create and approve CSRs", "high", "rbac",
           "create on certificatesigningrequests plus update on certificatesigningrequests/approval mints client "
           "certificates with arbitrary names."),
        _r("RBAC-TOKEN-REQUEST", "Can request service account tokens", "high", "rbac",
           "create on serviceaccounts/token issues tokens for existing service accounts."),
        _r("RBAC-PV-CREATE", "Can create PersistentVolumes", "medium", "rbac",
           "Arbitrary PersistentVolumes include hostPath volumes."),
        _r("RBAC-WEBHOOK-CONTROL", "Controls admission webhooks", "high", "rbac",
           "Webhook configurations can read, and for mutating webhooks change, every admitted object."),
        _r("RBAC-NAMESPACE-PATCH", "Can modify Namespace objects", "medium", "rbac",
           "Namespace labels drive Pod Security Admission levels and NetworkPolicy namespace selectors."),
        _r("RBAC-UNAUTHENTICATED", "Binding grants to unauthenticated users", "high", "rbac",
           "Bindings to system:unauthenticated give rights to anyone who can reach the API server."),
        _r("RBAC-ESCALATION-PATH", "Privilege escalation path", "critical", "rbac",
           "The subject can become another identity that holds a cluster-level dangerous capability."),
    ]
}


@dataclass
class Finding:
    rule_id: str
    message: str
    file: str
    line: int
    resource: str  # Kind/namespace/name, or Kind/name for cluster-scoped objects
    detail: str = ""  # container, volume, env name or subject: the unit the finding is about
    extra: dict = field(default_factory=dict)

    @property
    def rule(self) -> Rule:
        return RULES[self.rule_id]

    @property
    def severity(self) -> str:
        return self.extra.get("severity") or self.rule.severity

    def key(self) -> tuple[str, str, str]:
        """Identity used for evaluation against ground truth. RBAC findings are about a subject,
        not about the binding that happens to be cited as the location."""
        if self.rule.category == "rbac" and self.rule_id != "RBAC-UNAUTHENTICATED":
            return (self.rule_id, "", self.detail)
        return (self.rule_id, self.resource, self.detail)

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.rule.title,
            "severity": self.severity,
            "category": self.rule.category,
            "message": self.message,
            "file": self.file,
            "line": self.line,
            "resource": self.resource,
            "detail": self.detail,
            "extra": self.extra,
        }


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.line, f.rule_id, f.resource, f.detail),
    )
