"""Workload and exposure checks outside the Pod Security Standards."""

from __future__ import annotations

import re

from .findings import Finding
from .loader import PodView, Resource, dig, dig_line, line_of

# Names only: the value of a matching env var is never read into a message.
SECRET_NAME = re.compile(
    r"(PASSWORD|PASSWD|PASSPHRASE|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|AUTH_?KEY|CLIENT_?SECRET"
    r"|CONN(ECTION)?_?STRING|DSN)",
    re.IGNORECASE,
)
# Names that look secret-ish but are normally not secrets.
SECRET_NAME_ALLOW = re.compile(r"(_FILE|_PATH|_DIR|_URL_TEMPLATE|_TTL|_EXPIRY|_TIMEOUT|_LENGTH)$", re.IGNORECASE)


def split_image(image: str) -> tuple[str, str | None, str | None]:
    """Return (repository, tag, digest). A registry port (host:5000/x) is not a tag."""
    digest = None
    if "@" in image:
        image, digest = image.split("@", 1)
    tag = None
    last = image.rsplit("/", 1)[-1]
    if ":" in last:
        image, tag = image.rsplit(":", 1)
    return image, tag, digest


def image_findings(pv: PodView) -> list[Finding]:
    out = []
    for path, _list, c in pv.containers():
        name = str(c.get("name", "?"))
        image, line = dig_line(c, "image")
        line = line or pv.resource.line
        if not isinstance(image, str) or not image:
            continue
        repo, tag, digest = split_image(image)
        if digest is None and (tag is None or tag == "latest"):
            shown = f"{repo}:{tag}" if tag else repo
            why = "latest" if tag else "no tag"
            out.append(Finding("IMG-LATEST", f"container '{name}' image {shown} floats ({why})",
                               pv.resource.file, line, pv.ref, name, {"path": f"{path}.image"}))
        if digest is None:
            out.append(Finding("IMG-NO-DIGEST", f"container '{name}' image {repo} is not pinned by digest",
                               pv.resource.file, line, pv.ref, name, {"path": f"{path}.image"}))
    return out


def resource_findings(pv: PodView) -> list[Finding]:
    out = []
    for path, list_name, c in pv.containers(("containers", "initContainers")):
        name = str(c.get("name", "?"))
        res = c.get("resources") if isinstance(c.get("resources"), dict) else {}
        line = line_of(c, "resources") or line_of(c) or pv.resource.line
        for kind, rule in (("requests", "RES-MISSING-REQUESTS"), ("limits", "RES-MISSING-LIMITS")):
            block = res.get(kind) if isinstance(res.get(kind), dict) else {}
            missing = [r for r in ("cpu", "memory") if block.get(r) in (None, "")]
            if missing:
                out.append(Finding(rule, f"{list_name[:-1]} '{name}' has no {kind}.{' or '.join(missing)}",
                                   pv.resource.file, line, pv.ref, name,
                                   {"path": f"{path}.resources.{kind}", "missing": missing}))
    return out


def hostpath_findings(pv: PodView) -> list[Finding]:
    out = []
    for i, vol in enumerate(pv.spec.get("volumes") or []):
        if isinstance(vol, dict) and isinstance(vol.get("hostPath"), dict):
            host_path = str(vol["hostPath"].get("path", "?"))
            vname = str(vol.get("name", f"volume-{i}"))
            out.append(Finding("VOL-HOSTPATH", f"volume '{vname}' mounts node path {host_path}",
                               pv.resource.file, line_of(vol, "hostPath") or pv.resource.line, pv.ref, vname,
                               {"path": f"{pv.spec_path}.volumes[{i}].hostPath", "host_path": host_path}))
    return out


def automount_findings(pv: PodView, service_accounts: dict[tuple[str, str], Resource]) -> list[Finding]:
    """Token is mounted unless the pod says false, or the pod is silent and its ServiceAccount says false."""
    pod_value, line = dig_line(pv.spec, "automountServiceAccountToken")
    sa_name = pv.service_account
    sa = service_accounts.get((pv.namespace, sa_name))
    sa_value = sa.obj.get("automountServiceAccountToken") if sa is not None else None
    if pod_value is False or (pod_value is None and sa_value is False):
        return []
    if pod_value is True:
        why = "the pod sets automountServiceAccountToken: true"
    elif sa is None:
        why = f"neither the pod nor ServiceAccount '{sa_name}' (not in the inputs) sets it, so the default applies"
    else:
        why = f"neither the pod nor ServiceAccount '{sa_name}' sets it to false, so the default (mount) applies"
    return [Finding("SA-AUTOMOUNT", f"token for ServiceAccount '{sa_name}' is mounted: {why}",
                    pv.resource.file, line or pv.resource.line, pv.ref, "",
                    {"service_account": f"{pv.namespace}/{sa_name}"})]


def secret_env_findings(pv: PodView) -> list[Finding]:
    out = []
    for path, _list, c in pv.containers():
        cname = str(c.get("name", "?"))
        for j, env in enumerate(c.get("env") or []):
            if not isinstance(env, dict):
                continue
            name = str(env.get("name", ""))
            if "value" not in env or env.get("valueFrom") is not None:
                continue
            if env.get("value") in (None, ""):
                continue
            if not SECRET_NAME.search(name) or SECRET_NAME_ALLOW.search(name):
                continue
            out.append(Finding("SECRET-ENV-LITERAL",
                               f"container '{cname}' sets {name} as a literal value (value not shown); "
                               "use valueFrom.secretKeyRef",
                               pv.resource.file, line_of(env, "value") or line_of(env) or pv.resource.line,
                               pv.ref, f"{cname}/{name}", {"path": f"{path}.env[{j}]"}))
    return out


def service_findings(res: Resource) -> list[Finding]:
    stype, line = dig_line(res.obj, "spec", "type")
    if stype not in ("LoadBalancer", "NodePort"):
        return []
    ports = dig(res.obj, "spec", "ports") or []
    shown = ", ".join(
        f"{p.get('port')}" + (f"->node:{p['nodePort']}" if isinstance(p, dict) and p.get("nodePort") else "")
        for p in ports if isinstance(p, dict)
    )
    src = dig(res.obj, "spec", "loadBalancerSourceRanges")
    scope = f"; source ranges {', '.join(map(str, src))}" if src else "; no loadBalancerSourceRanges"
    scope = scope if stype == "LoadBalancer" else ""
    return [Finding("SVC-EXPOSED", f"Service type {stype} exposes ports [{shown}]{scope}",
                    res.file, line or res.line, res.ref, "", {"type": stype})]


def ingress_findings(res: Resource) -> list[Finding]:
    rules = dig(res.obj, "spec", "rules") or []
    hosts = sorted({str(r.get("host") or "*") for r in rules if isinstance(r, dict)}) or ["*"]
    tls = dig(res.obj, "spec", "tls") or []
    covered = set()
    for entry in tls:
        if isinstance(entry, dict):
            covered.update(str(h) for h in (entry.get("hosts") or []))
    missing = hosts if not tls else [h for h in hosts if h not in covered and h != "*"]
    if not missing:
        return []
    what = "has no spec.tls" if not tls else "spec.tls does not cover"
    return [Finding("INGRESS-NO-TLS", f"Ingress {what}: {', '.join(missing)}",
                    res.file, line_of(res.obj, "spec") or res.line, res.ref, "", {"hosts": missing})]
