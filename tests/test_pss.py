from __future__ import annotations

import pytest

from k8s_posture.pss import CONTROLS, evaluate_pod

from .conftest import one_view, restricted_pod


def _ctr(p: dict) -> dict:
    return p["spec"]["containers"][0]


def _csc(p: dict) -> dict:
    return _ctr(p)["securityContext"]


def _psc(p: dict) -> dict:
    return p["spec"]["securityContext"]


def failures(p: dict) -> set[str]:
    return set(evaluate_pod(one_view(p)).failures)


def test_restricted_pod_passes_everything():
    result = evaluate_pod(one_view(restricted_pod()))
    assert result.failures == {}
    assert result.level == "restricted"


def test_all_documented_controls_present():
    names = {(c.level, c.name) for c in CONTROLS}
    for n in ["HostProcess", "Host Namespaces", "Privileged Containers", "Capabilities", "HostPath Volumes",
              "Host Ports", "Host Probes / Lifecycle Hooks", "AppArmor", "SELinux", "/proc Mount Type", "Seccomp",
              "Sysctls"]:
        assert ("baseline", n) in names
    for n in ["Volume Types", "Privilege Escalation", "Running as Non-root", "Running as Non-root user", "Seccomp",
              "Capabilities"]:
        assert ("restricted", n) in names


# (mutation, expected failing control ids). Each case breaks exactly one documented field.
CASES = {
    "host_process_pod": (lambda p: _psc(p).update(windowsOptions={"hostProcess": True}), {"PSS-HOST-PROCESS"}),
    "host_process_ctr": (lambda p: _csc(p).update(windowsOptions={"hostProcess": True}), {"PSS-HOST-PROCESS"}),
    "host_network": (lambda p: p["spec"].update(hostNetwork=True), {"PSS-HOST-NAMESPACES"}),
    "host_pid": (lambda p: p["spec"].update(hostPID=True), {"PSS-HOST-NAMESPACES"}),
    "host_ipc": (lambda p: p["spec"].update(hostIPC=True), {"PSS-HOST-NAMESPACES"}),
    "privileged": (lambda p: _csc(p).update(privileged=True), {"PSS-PRIVILEGED"}),
    "cap_sys_admin": (lambda p: _csc(p)["capabilities"].update(add=["SYS_ADMIN"]),
                      {"PSS-CAPABILITIES-BASELINE", "PSS-CAPABILITIES-RESTRICTED"}),
    "cap_baseline_ok_restricted_no": (lambda p: _csc(p)["capabilities"].update(add=["KILL"]),
                                      {"PSS-CAPABILITIES-RESTRICTED"}),
    "cap_no_drop_all": (lambda p: _csc(p)["capabilities"].update(drop=["NET_RAW"]), {"PSS-CAPABILITIES-RESTRICTED"}),
    "hostpath": (lambda p: p["spec"]["volumes"].append({"name": "h", "hostPath": {"path": "/etc"}}),
                 {"PSS-HOSTPATH-VOLUMES", "PSS-VOLUME-TYPES"}),
    "host_port": (lambda p: _ctr(p)["ports"][0].update(hostPort=80), {"PSS-HOST-PORTS"}),
    "probe_host": (lambda p: _ctr(p).update(livenessProbe={"tcpSocket": {"port": 1, "host": "192.0.2.1"}}),
                   {"PSS-HOST-PROBES"}),
    "lifecycle_host": (lambda p: _ctr(p).update(lifecycle={"preStop": {"httpGet": {"port": 1, "host": "192.0.2.1"}}}),
                       {"PSS-HOST-PROBES"}),
    "apparmor_field": (lambda p: _psc(p).update(appArmorProfile={"type": "Unconfined"}), {"PSS-APPARMOR"}),
    "apparmor_annotation": (lambda p: p["metadata"].update(
        annotations={"container.apparmor.security.beta.kubernetes.io/app": "unconfined"}), {"PSS-APPARMOR"}),
    "selinux_type": (lambda p: _csc(p).update(seLinuxOptions={"type": "spc_t"}), {"PSS-SELINUX"}),
    "selinux_role": (lambda p: _psc(p).update(seLinuxOptions={"role": "sysadm_r"}), {"PSS-SELINUX"}),
    "proc_mount": (lambda p: _csc(p).update(procMount="Unmasked"), {"PSS-PROC-MOUNT"}),
    "seccomp_unconfined": (lambda p: _psc(p).update(seccompProfile={"type": "Unconfined"}),
                           {"PSS-SECCOMP-BASELINE", "PSS-SECCOMP-RESTRICTED"}),
    "seccomp_missing": (lambda p: _psc(p).pop("seccompProfile"), {"PSS-SECCOMP-RESTRICTED"}),
    "sysctl_unsafe": (lambda p: _psc(p).update(sysctls=[{"name": "kernel.msgmax", "value": "1"}]), {"PSS-SYSCTLS"}),
    "volume_nfs": (lambda p: p["spec"]["volumes"].append({"name": "n", "nfs": {"server": "nfs.example.com",
                                                                                 "path": "/x"}}),
                   {"PSS-VOLUME-TYPES"}),
    "priv_esc_true": (lambda p: _csc(p).update(allowPrivilegeEscalation=True), {"PSS-PRIVILEGE-ESCALATION"}),
    "priv_esc_unset": (lambda p: _csc(p).pop("allowPrivilegeEscalation"), {"PSS-PRIVILEGE-ESCALATION"}),
    "non_root_unset": (lambda p: _psc(p).pop("runAsNonRoot"), {"PSS-RUN-AS-NON-ROOT"}),
    "non_root_false_ctr": (lambda p: _csc(p).update(runAsNonRoot=False), {"PSS-RUN-AS-NON-ROOT"}),
    "non_root_false_pod": (lambda p: _psc(p).update(runAsNonRoot=False), {"PSS-RUN-AS-NON-ROOT"}),
    "run_as_user_0_pod": (lambda p: _psc(p).update(runAsUser=0), {"PSS-RUN-AS-USER"}),
    "run_as_user_0_ctr": (lambda p: _csc(p).update(runAsUser=0), {"PSS-RUN-AS-USER"}),
}

ALLOWED = {
    "cap_net_bind": lambda p: _csc(p)["capabilities"].update(add=["NET_BIND_SERVICE"]),
    "host_port_zero": lambda p: _ctr(p)["ports"][0].update(hostPort=0),
    "probe_host_empty": lambda p: _ctr(p).update(readinessProbe={"httpGet": {"port": 1, "host": ""}}),
    "apparmor_localhost": lambda p: _csc(p).update(appArmorProfile={"type": "Localhost", "localhostProfile": "x"}),
    "apparmor_annotation_ok": lambda p: p["metadata"].update(
        annotations={"container.apparmor.security.beta.kubernetes.io/app": "localhost/custom"}),
    "selinux_container_engine_t": lambda p: _psc(p).update(seLinuxOptions={"type": "container_engine_t"}),
    "selinux_level_only": lambda p: _psc(p).update(seLinuxOptions={"level": "s0:c1,c2"}),
    "proc_default": lambda p: _csc(p).update(procMount="Default"),
    "seccomp_ctr_only": lambda p: (_psc(p).pop("seccompProfile"),
                                   _csc(p).update(seccompProfile={"type": "Localhost", "localhostProfile": "a.json"})),
    "sysctl_safe_137": lambda p: _psc(p).update(sysctls=[{"name": "net.ipv4.tcp_notsent_lowat", "value": "1"}]),
    "volume_projected": lambda p: p["spec"]["volumes"].append({"name": "p", "projected": {"sources": []}}),
    "volume_csi": lambda p: p["spec"]["volumes"].append({"name": "c", "csi": {"driver": "d.example.com"}}),
    "non_root_ctr_only": lambda p: (_psc(p).pop("runAsNonRoot"), _csc(p).update(runAsNonRoot=True)),
    "run_as_user_nonzero": lambda p: _csc(p).update(runAsUser=1000),
}


@pytest.mark.parametrize("case", sorted(CASES))
def test_each_control_fails_on_its_field(case):
    mutate, expected = CASES[case]
    p = restricted_pod()
    mutate(p)
    assert failures(p) == expected


@pytest.mark.parametrize("case", sorted(ALLOWED))
def test_documented_allowed_values_pass(case):
    p = restricted_pod()
    ALLOWED[case](p)
    assert failures(p) == set()


def test_ephemeral_and_init_containers_are_checked():
    p = restricted_pod()
    p["spec"]["ephemeralContainers"] = [{"name": "dbg", "image": "x", "securityContext": {"privileged": True}}]
    assert "PSS-PRIVILEGED" in failures(p)
    p = restricted_pod()
    p["spec"]["initContainers"] = [{"name": "init", "image": "x", "securityContext": {"procMount": "Unmasked"}}]
    assert "PSS-PROC-MOUNT" in failures(p)


def test_probe_host_not_checked_on_ephemeral_containers():
    # The docs list probe/lifecycle host fields for containers and initContainers only.
    p = restricted_pod()
    p["spec"]["ephemeralContainers"] = [{
        "name": "dbg", "image": "x",
        "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
        "livenessProbe": {"httpGet": {"port": 1, "host": "192.0.2.1"}}}]
    assert "PSS-HOST-PROBES" not in failures(p)


def test_windows_pods_skip_linux_only_controls():
    p = restricted_pod()
    p["spec"]["os"] = {"name": "windows"}
    _psc(p).pop("seccompProfile")
    _csc(p).pop("allowPrivilegeEscalation")
    _csc(p).pop("capabilities")
    result = evaluate_pod(one_view(p))
    assert result.windows and result.level == "restricted"
    p["spec"]["os"] = {"name": "linux"}
    assert failures(p) == {"PSS-SECCOMP-RESTRICTED", "PSS-PRIVILEGE-ESCALATION", "PSS-CAPABILITIES-RESTRICTED"}


def test_levels():
    p = restricted_pod()
    _csc(p)["allowPrivilegeEscalation"] = True
    assert evaluate_pod(one_view(p)).level == "baseline"
    p["spec"]["hostNetwork"] = True
    assert evaluate_pod(one_view(p)).level == "privileged"


def test_cronjob_unwrapped_with_paths_and_lines():
    p = restricted_pod()
    p["spec"]["hostPID"] = True
    cron = {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "nightly", "namespace": "ops"},
            "spec": {"schedule": "0 1 * * *", "jobTemplate": {"spec": {"template": {
                "metadata": {"labels": {"app": "nightly"}}, "spec": p["spec"]}}}}}
    view = one_view(cron)
    assert view.spec_path == "spec.jobTemplate.spec.template.spec"
    result = evaluate_pod(view)
    v = result.failures["PSS-HOST-NAMESPACES"][0]
    assert v.path == "spec.jobTemplate.spec.template.spec.hostPID"
    assert v.line > 1
