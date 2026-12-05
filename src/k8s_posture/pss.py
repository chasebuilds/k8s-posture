"""Pod Security Standards evaluator (baseline and restricted profiles).

Encoded control by control from the Kubernetes "Pod Security Standards" page
(see PSS_DOCS_VERSION). Each control lists the restricted fields and allowed
values exactly as that page documents them. Comments name the documented
allowed values next to each check.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from . import PSS_DOCS_VERSION
from .findings import Finding
from .loader import PodView, dig_line

ALL_CONTAINERS = ("containers", "initContainers", "ephemeralContainers")

BASELINE_CAPABILITIES = frozenset(
    {
        "AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD",
        "NET_BIND_SERVICE", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT",
    }
)
SELINUX_TYPES = frozenset({"container_t", "container_init_t", "container_kvm_t", "container_engine_t"})
SAFE_SYSCTLS = frozenset(
    {
        "kernel.shm_rmid_forced",
        "net.ipv4.ip_local_port_range",
        "net.ipv4.ip_unprivileged_port_start",
        "net.ipv4.tcp_syncookies",
        "net.ipv4.ping_group_range",
        "net.ipv4.ip_local_reserved_ports",  # since 1.27
        "net.ipv4.tcp_keepalive_time",  # since 1.29
        "net.ipv4.tcp_fin_timeout",  # since 1.29
        "net.ipv4.tcp_keepalive_intvl",  # since 1.29
        "net.ipv4.tcp_keepalive_probes",  # since 1.29
        "net.ipv4.tcp_rmem",  # since 1.32
        "net.ipv4.tcp_wmem",  # since 1.32
        "net.ipv4.tcp_slow_start_after_idle",  # since 1.37
        "net.ipv4.tcp_notsent_lowat",  # since 1.37
    }
)
RESTRICTED_VOLUME_FIELDS = (
    "configMap", "csi", "downwardAPI", "emptyDir", "ephemeral", "persistentVolumeClaim", "projected", "secret",
)
SECCOMP_OK = ("RuntimeDefault", "Localhost")
APPARMOR_ANNOTATION = "container.apparmor.security.beta.kubernetes.io/"
PROBES = ("livenessProbe", "readinessProbe", "startupProbe")
HOOKS = ("postStart", "preStop")


@dataclass
class Violation:
    path: str
    value: object
    line: int


@dataclass(frozen=True)
class Control:
    id: str  # rule id, e.g. PSS-PRIVILEGED
    name: str  # name as written on the docs page
    level: str  # baseline | restricted
    linux_only: bool
    check: Callable[[PodView], list[Violation]]


def _field(pv: PodView, path: str, obj: dict, *keys: str) -> tuple[object, Violation]:
    value, line = dig_line(obj, *keys)
    return value, Violation(f"{path}.{'.'.join(keys)}", value, line or pv.resource.line)


def _pod_sc(pv: PodView, *keys: str) -> tuple[object, Violation]:
    return _field(pv, pv.spec_path, pv.spec, "securityContext", *keys)


def _each_container(pv: PodView, lists=ALL_CONTAINERS) -> Iterator[tuple[str, dict]]:
    for path, _list, c in pv.containers(lists):
        yield path, c


def _check_values(pv: PodView, pod_keys: tuple[str, ...] | None, ctr_keys: tuple[str, ...], ok) -> list[Violation]:
    out = []
    if pod_keys is not None:
        value, v = _field(pv, pv.spec_path, pv.spec, *pod_keys)
        if not ok(value):
            out.append(v)
    for path, c in _each_container(pv):
        value, v = _field(pv, path, c, *ctr_keys)
        if not ok(value):
            out.append(v)
    return out


# ---------------------------------------------------------------- baseline


def host_process(pv: PodView) -> list[Violation]:
    # Allowed: Undefined/nil, false
    keys = ("securityContext", "windowsOptions", "hostProcess")
    return _check_values(pv, keys, keys, lambda v: v is None or v is False)


def host_namespaces(pv: PodView) -> list[Violation]:
    # spec.hostNetwork, spec.hostPID, spec.hostIPC. Allowed: Undefined/nil, false
    out = []
    for key in ("hostNetwork", "hostPID", "hostIPC"):
        value, v = _field(pv, pv.spec_path, pv.spec, key)
        if not (value is None or value is False):
            out.append(v)
    return out


def privileged(pv: PodView) -> list[Violation]:
    # Allowed: Undefined/nil, false
    return _check_values(pv, None, ("securityContext", "privileged"), lambda v: v is None or v is False)


def capabilities_baseline(pv: PodView) -> list[Violation]:
    # capabilities.add allowed: Undefined/nil or members of BASELINE_CAPABILITIES
    out = []
    for path, c in _each_container(pv):
        add, v = _field(pv, path, c, "securityContext", "capabilities", "add")
        if add is None:
            continue
        bad = [x for x in (add if isinstance(add, list) else [add]) if str(x) not in BASELINE_CAPABILITIES]
        if bad:
            v.value = bad
            out.append(v)
    return out


def hostpath_volumes(pv: PodView) -> list[Violation]:
    # spec.volumes[*].hostPath. Allowed: Undefined/nil
    out = []
    for i, vol in enumerate(pv.spec.get("volumes") or []):
        if isinstance(vol, dict) and vol.get("hostPath") is not None:
            value, v = _field(pv, f"{pv.spec_path}.volumes[{i}]", vol, "hostPath")
            v.value = dig_line(value, "path")[0] if isinstance(value, dict) else value
            out.append(v)
    return out


def host_ports(pv: PodView) -> list[Violation]:
    # ports[*].hostPort. Allowed: Undefined/nil, 0 (known lists are not supported by built-in admission)
    out = []
    for path, c in _each_container(pv):
        for j, port in enumerate(c.get("ports") or []):
            if isinstance(port, dict):
                value, v = _field(pv, f"{path}.ports[{j}]", port, "hostPort")
                if value not in (None, 0):
                    out.append(v)
    return out


def host_probes(pv: PodView) -> list[Violation]:
    # Probes and lifecycle hooks on containers and initContainers (ephemeral containers are not listed).
    # Allowed: Undefined/nil, ""
    out = []
    for path, c in _each_container(pv, ("containers", "initContainers")):
        candidates = [(p, h) for p in PROBES for h in ("httpGet", "tcpSocket")]
        candidates += [(f"lifecycle.{hook}", h) for hook in HOOKS for h in ("tcpSocket", "httpGet")]
        for prefix, handler in candidates:
            keys = (*prefix.split("."), handler, "host")
            value, v = _field(pv, path, c, *keys)
            if value not in (None, ""):
                out.append(v)
    return out


def apparmor(pv: PodView) -> list[Violation]:
    # appArmorProfile.type allowed: Undefined/nil, RuntimeDefault, Localhost
    keys = ("securityContext", "appArmorProfile", "type")
    out = _check_values(pv, keys, keys, lambda v: v is None or v in ("RuntimeDefault", "Localhost"))
    # metadata.annotations["container.apparmor.security.beta.kubernetes.io/*"]
    # allowed: Undefined/nil, runtime/default, localhost/*
    ann = pv.annotations
    for key in sorted(str(k) for k in ann):
        if key.startswith(APPARMOR_ANNOTATION):
            value = ann.get(key)
            if value is None or value == "runtime/default" or str(value).startswith("localhost/"):
                continue
            line = ann.line_of(key) if hasattr(ann, "line_of") else pv.resource.line
            meta_path = pv.spec_path[: -len("spec")] + "metadata" if pv.spec_path != "spec" else "metadata"
            out.append(Violation(f'{meta_path}.annotations["{key}"]', value, line))
    return out


def selinux(pv: PodView) -> list[Violation]:
    # type allowed: Undefined/"", container_t, container_init_t, container_kvm_t, container_engine_t
    # user and role allowed: Undefined/""
    base = ("securityContext", "seLinuxOptions")
    out = _check_values(pv, (*base, "type"), (*base, "type"), lambda v: v in (None, "") or v in SELINUX_TYPES)
    for key in ("user", "role"):
        out += _check_values(pv, (*base, key), (*base, key), lambda v: v in (None, ""))
    return out


def proc_mount(pv: PodView) -> list[Violation]:
    # Allowed: Undefined/nil, Default
    return _check_values(pv, None, ("securityContext", "procMount"), lambda v: v is None or v == "Default")


def seccomp_baseline(pv: PodView) -> list[Violation]:
    # Allowed: Undefined/nil, RuntimeDefault, Localhost
    keys = ("securityContext", "seccompProfile", "type")
    return _check_values(pv, keys, keys, lambda v: v is None or v in SECCOMP_OK)


def sysctls(pv: PodView) -> list[Violation]:
    # spec.securityContext.sysctls[*].name allowed: Undefined/nil or the documented safe set
    out = []
    items, _ = dig_line(pv.spec, "securityContext", "sysctls")
    for i, item in enumerate(items or []):
        if isinstance(item, dict):
            value, v = _field(pv, f"{pv.spec_path}.securityContext.sysctls[{i}]", item, "name")
            if value is not None and value not in SAFE_SYSCTLS:
                out.append(v)
    return out


# ---------------------------------------------------------------- restricted


def volume_types(pv: PodView) -> list[Violation]:
    # Every spec.volumes[*] must set one of RESTRICTED_VOLUME_FIELDS to a non-null value.
    out = []
    for i, vol in enumerate(pv.spec.get("volumes") or []):
        if not isinstance(vol, dict):
            continue
        if any(vol.get(k) is not None for k in RESTRICTED_VOLUME_FIELDS):
            continue
        kinds = sorted(str(k) for k in vol if k != "name" and vol.get(k) is not None) or ["<none>"]
        line = getattr(vol, "line", 0) or pv.resource.line
        out.append(Violation(f"{pv.spec_path}.volumes[{i}]", kinds, line))
    return out


def privilege_escalation(pv: PodView) -> list[Violation]:
    # Allowed: false (undefined is not allowed)
    return _check_values(pv, None, ("securityContext", "allowPrivilegeEscalation"), lambda v: v is False)


def run_as_non_root(pv: PodView) -> list[Violation]:
    # Allowed: true. Container fields may be undefined/nil if pod-level runAsNonRoot is true.
    out = []
    pod_value, pod_v = _pod_sc(pv, "runAsNonRoot")
    if pod_value is not None and pod_value is not True:
        out.append(pod_v)
    for path, c in _each_container(pv):
        value, v = _field(pv, path, c, "securityContext", "runAsNonRoot")
        if value is None:
            if pod_value is not True:
                v.value = None
                out.append(v)
        elif value is not True:
            out.append(v)
    return out


def run_as_user(pv: PodView) -> list[Violation]:
    # Allowed: any non-zero value, undefined/null
    keys = ("securityContext", "runAsUser")
    return _check_values(pv, keys, keys, lambda v: v is None or v != 0)


def seccomp_restricted(pv: PodView) -> list[Violation]:
    # Allowed: RuntimeDefault, Localhost. Container fields may be undefined if the pod-level field is set
    # appropriately; the pod-level field may be undefined if all container-level fields are set.
    out = []
    pod_value, pod_v = _pod_sc(pv, "seccompProfile", "type")
    if pod_value is not None and pod_value not in SECCOMP_OK:
        out.append(pod_v)
    for path, c in _each_container(pv):
        value, v = _field(pv, path, c, "securityContext", "seccompProfile", "type")
        if value is None:
            if pod_value not in SECCOMP_OK:
                out.append(v)
        elif value not in SECCOMP_OK:
            out.append(v)
    return out


def capabilities_restricted(pv: PodView) -> list[Violation]:
    # drop: any list that includes ALL. add: Undefined/nil or NET_BIND_SERVICE.
    out = []
    for path, c in _each_container(pv):
        drop, v = _field(pv, path, c, "securityContext", "capabilities", "drop")
        if not (isinstance(drop, list) and "ALL" in [str(x) for x in drop]):
            out.append(v)
        add, v = _field(pv, path, c, "securityContext", "capabilities", "add")
        if add is not None:
            bad = [x for x in (add if isinstance(add, list) else [add]) if str(x) != "NET_BIND_SERVICE"]
            if bad:
                v.value = bad
                out.append(v)
    return out


CONTROLS: tuple[Control, ...] = (
    Control("PSS-HOST-PROCESS", "HostProcess", "baseline", False, host_process),
    Control("PSS-HOST-NAMESPACES", "Host Namespaces", "baseline", False, host_namespaces),
    Control("PSS-PRIVILEGED", "Privileged Containers", "baseline", False, privileged),
    Control("PSS-CAPABILITIES-BASELINE", "Capabilities", "baseline", False, capabilities_baseline),
    Control("PSS-HOSTPATH-VOLUMES", "HostPath Volumes", "baseline", False, hostpath_volumes),
    Control("PSS-HOST-PORTS", "Host Ports", "baseline", False, host_ports),
    Control("PSS-HOST-PROBES", "Host Probes / Lifecycle Hooks", "baseline", False, host_probes),
    Control("PSS-APPARMOR", "AppArmor", "baseline", False, apparmor),
    Control("PSS-SELINUX", "SELinux", "baseline", False, selinux),
    Control("PSS-PROC-MOUNT", "/proc Mount Type", "baseline", False, proc_mount),
    Control("PSS-SECCOMP-BASELINE", "Seccomp", "baseline", False, seccomp_baseline),
    Control("PSS-SYSCTLS", "Sysctls", "baseline", False, sysctls),
    Control("PSS-VOLUME-TYPES", "Volume Types", "restricted", False, volume_types),
    Control("PSS-PRIVILEGE-ESCALATION", "Privilege Escalation", "restricted", True, privilege_escalation),
    Control("PSS-RUN-AS-NON-ROOT", "Running as Non-root", "restricted", False, run_as_non_root),
    Control("PSS-RUN-AS-USER", "Running as Non-root user", "restricted", False, run_as_user),
    Control("PSS-SECCOMP-RESTRICTED", "Seccomp", "restricted", True, seccomp_restricted),
    Control("PSS-CAPABILITIES-RESTRICTED", "Capabilities", "restricted", True, capabilities_restricted),
)
CONTROL_BY_ID = {c.id: c for c in CONTROLS}


@dataclass
class PodResult:
    pod: PodView
    level: str  # restricted | baseline | privileged
    failures: dict[str, list[Violation]] = field(default_factory=dict)
    windows: bool = False

    def to_dict(self) -> dict:
        return {
            "resource": self.pod.ref,
            "file": self.pod.resource.file,
            "line": self.pod.resource.line,
            "level": self.level,
            "os": "windows" if self.windows else "linux",
            "failed_controls": {
                cid: [{"path": v.path, "line": v.line} for v in vs] for cid, vs in self.failures.items()
            },
        }


def is_windows(pv: PodView) -> bool:
    value, _ = dig_line(pv.spec, "os", "name")
    return value == "windows"


def evaluate_pod(pv: PodView) -> PodResult:
    windows = is_windows(pv)
    failures: dict[str, list[Violation]] = {}
    for control in CONTROLS:
        if control.linux_only and windows:
            continue  # "only required if .spec.os.name is not windows"
        violations = control.check(pv)
        if violations:
            failures[control.id] = violations
    if any(CONTROL_BY_ID[c].level == "baseline" for c in failures):
        level = "privileged"
    elif failures:
        level = "baseline"
    else:
        level = "restricted"
    return PodResult(pod=pv, level=level, failures=failures, windows=windows)


def _fmt_value(value: object) -> str:
    if value is None:
        return "undefined"
    if isinstance(value, list):
        return "[" + ", ".join(str(x) for x in value) + "]"
    return repr(value) if isinstance(value, str) else str(value).lower() if isinstance(value, bool) else str(value)


def findings_for(result: PodResult) -> list[Finding]:
    out = []
    for cid, violations in result.failures.items():
        control = CONTROL_BY_ID[cid]
        first = min(violations, key=lambda v: v.line)
        fields = "; ".join(f"{v.path}={_fmt_value(v.value)}" for v in violations[:6])
        more = f" (+{len(violations) - 6} more)" if len(violations) > 6 else ""
        out.append(
            Finding(
                rule_id=cid,
                message=f"{control.level} control '{control.name}' fails: {fields}{more}",
                file=result.pod.resource.file,
                line=first.line,
                resource=result.pod.ref,
                extra={"pss_level": control.level, "fields": [v.path for v in violations],
                       "pss_version": PSS_DOCS_VERSION},
            )
        )
    return out
