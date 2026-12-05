"""NetworkPolicy reachability, following the Kubernetes "Network Policies" concept page.

Semantics encoded here:
- A pod is non-isolated for a direction until some policy selects it with that direction in policyTypes.
- policyTypes omitted: Ingress is always set; Egress is set only if the policy has egress rules.
- Policies are additive (union). A connection needs the source's egress AND the destination's ingress.
- A peer with only podSelector means pods in the policy's namespace; only namespaceSelector means all pods
  in matching namespaces; both in one element means matching pods in matching namespaces.
- An empty or missing from/to matches all peers; empty or missing ports matches all ports.
- ipBlock matches IP addresses in cidr minus each except range. Pod IPs are unknown offline, so pod
  peers never match ipBlock (the docs say ipBlock should be used for cluster-external IPs).
- A pod cannot block access to itself. Traffic from the pod's own node is always allowed (not modelled:
  there are no nodes offline).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from .loader import PodView, Resource, line_of
from .selectors import describe_selector, selector_matches

NS_NAME_LABEL = "kubernetes.io/metadata.name"


@dataclass
class PodEndpoint:
    namespace: str
    name: str
    labels: dict[str, str]
    ports: list[tuple[str, int, str]]  # (name, containerPort, protocol)
    ref: str = ""

    @property
    def id(self) -> str:
        return f"{self.namespace}/{self.name}"


@dataclass
class IpEndpoint:
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address

    @property
    def id(self) -> str:
        return str(self.ip)


Endpoint = PodEndpoint | IpEndpoint


@dataclass
class Peer:
    pod_selector: dict | None
    namespace_selector: dict | None
    cidr: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None
    excepts: list = field(default_factory=list)

    def describe(self, policy_ns: str) -> str:
        if self.cidr is not None:
            ex = f" except {', '.join(map(str, self.excepts))}" if self.excepts else ""
            return f"ipBlock {self.cidr}{ex}"
        parts = []
        if self.namespace_selector is not None:
            parts.append(f"namespaces [{describe_selector(self.namespace_selector)}]")
        else:
            parts.append(f"namespace {policy_ns}")
        parts.append(f"pods [{describe_selector(self.pod_selector)}]" if self.pod_selector is not None else "all pods")
        return " / ".join(parts)


@dataclass
class PortSpec:
    protocol: str
    port: int | str | None
    end_port: int | None

    def describe(self) -> str:
        if self.port is None:
            return f"all {self.protocol}"
        if self.end_port:
            return f"{self.protocol} {self.port}-{self.end_port}"
        return f"{self.protocol} {self.port}"


@dataclass
class NetRule:
    peers: list[Peer] | None  # None: matches all peers
    ports: list[PortSpec] | None  # None: matches all ports
    line: int


@dataclass
class Policy:
    resource: Resource
    namespace: str
    pod_selector: dict
    types: set[str]
    ingress: list[NetRule]
    egress: list[NetRule]

    @property
    def name(self) -> str:
        return f"{self.namespace}/{self.resource.name}"


@dataclass
class Verdict:
    allowed: bool
    egress_ok: bool
    ingress_ok: bool
    egress_reason: str
    ingress_reason: str
    egress_policies: list[str]
    ingress_policies: list[str]

    def explain(self) -> list[str]:
        return [f"egress: {self.egress_reason}", f"ingress: {self.ingress_reason}"]

    def to_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "egress": {"allowed": self.egress_ok, "reason": self.egress_reason, "policies": self.egress_policies},
            "ingress": {"allowed": self.ingress_ok, "reason": self.ingress_reason, "policies": self.ingress_policies},
        }


def _peers(items, line_default: int) -> list[Peer] | None:
    if not items:
        return None
    out = []
    for item in items:
        if not isinstance(item, dict):
            continue
        block = item.get("ipBlock")
        if isinstance(block, dict) and block.get("cidr"):
            try:
                cidr = ipaddress.ip_network(str(block["cidr"]), strict=False)
                excepts = [ipaddress.ip_network(str(e), strict=False) for e in block.get("except") or []]
            except ValueError:
                continue
            out.append(Peer(None, None, cidr, excepts))
            continue
        ps = item.get("podSelector")
        ns = item.get("namespaceSelector")
        out.append(Peer(ps if isinstance(ps, dict) else None, ns if isinstance(ns, dict) else None))
    return out


def _ports(items) -> list[PortSpec] | None:
    if not items:
        return None
    out = []
    for p in items:
        if not isinstance(p, dict):
            continue
        port = p.get("port")
        if isinstance(port, str) and port.isdigit():
            port = int(port)
        end = p.get("endPort")
        out.append(PortSpec(str(p.get("protocol") or "TCP"), port, int(end) if isinstance(end, int) else None))
    return out


def parse_policy(res: Resource) -> Policy:
    spec = res.obj.get("spec") if isinstance(res.obj.get("spec"), dict) else {}
    ingress_raw = spec.get("ingress") or []
    egress_raw = spec.get("egress") or []
    types = spec.get("policyTypes")
    if types:
        type_set = {str(t) for t in types}
    else:
        # "by default Ingress will always be set and Egress will be set if the NetworkPolicy has any egress rules"
        type_set = {"Ingress"} | ({"Egress"} if egress_raw else set())

    def rules(raw, key):
        return [
            NetRule(_peers(r.get(key), line_of(r)), _ports(r.get("ports")), line_of(r) or res.line)
            for r in raw
            if isinstance(r, dict)
        ]

    sel = spec.get("podSelector")
    return Policy(res, res.namespace or "default", sel if isinstance(sel, dict) else {}, type_set,
                  rules(ingress_raw, "from"), rules(egress_raw, "to"))


class NetModel:
    def __init__(self, resources: list[Resource], pods: list[PodView]) -> None:
        self.namespace_labels: dict[str, dict[str, str]] = {}
        for res in resources:
            if res.kind == "Namespace":
                self.namespace_labels[res.name] = {**res.labels, NS_NAME_LABEL: res.name}
        self.policies = [parse_policy(r) for r in resources if r.kind == "NetworkPolicy"]
        self.pods: list[PodEndpoint] = []
        for pv in pods:
            ports = []
            for _path, _l, c in pv.containers(("containers", "initContainers")):
                for p in c.get("ports") or []:
                    if isinstance(p, dict) and isinstance(p.get("containerPort"), int):
                        ports.append((str(p.get("name") or ""), p["containerPort"], str(p.get("protocol") or "TCP")))
            self.pods.append(PodEndpoint(pv.namespace, pv.name, pv.labels, ports, pv.ref))
        for ns in {p.namespace for p in self.pods} | {p.namespace for p in self.policies}:
            # The control plane sets kubernetes.io/metadata.name on every namespace.
            self.namespace_labels.setdefault(ns, {NS_NAME_LABEL: ns})

    # ------------------------------------------------------------ lookup

    def find(self, text: str) -> Endpoint:
        try:
            return IpEndpoint(ipaddress.ip_address(text))
        except ValueError:
            pass
        ns, slash, name = text.partition("/")
        if not slash:
            ns, name = "default", text
        if "/" in name:  # ns/Kind/name
            kind, _, name = name.partition("/")
            matches = [p for p in self.pods if p.namespace == ns and p.name == name and p.ref.startswith(kind + "/")]
        else:
            matches = [p for p in self.pods if p.namespace == ns and p.name == name]
        if not matches:
            raise KeyError(f"no pod or workload named {text!r} in the inputs")
        if len(matches) > 1:
            raise KeyError(f"{text!r} is ambiguous: {', '.join(m.ref for m in matches)}; use NAMESPACE/KIND/NAME")
        return matches[0]

    # ------------------------------------------------------------ evaluation

    def selects(self, policy: Policy, pod: PodEndpoint) -> bool:
        return policy.namespace == pod.namespace and selector_matches(policy.pod_selector, pod.labels)

    def _peer_matches(self, peer: Peer, policy_ns: str, ep: Endpoint) -> bool:
        if peer.cidr is not None:
            if not isinstance(ep, IpEndpoint) or ep.ip.version != peer.cidr.version:
                return False
            return ep.ip in peer.cidr and not any(
                ep.ip in ex for ex in peer.excepts if ex.version == ep.ip.version
            )
        if isinstance(ep, IpEndpoint):
            return False
        if peer.namespace_selector is None:
            ns_ok = ep.namespace == policy_ns
        else:
            ns_ok = selector_matches(peer.namespace_selector, self.namespace_labels.get(ep.namespace, {}))
        pod_ok = peer.pod_selector is None or selector_matches(peer.pod_selector, ep.labels)
        return ns_ok and pod_ok

    @staticmethod
    def _port_matches(spec: PortSpec, dst: Endpoint, port: int, protocol: str) -> bool:
        if spec.protocol.upper() != protocol.upper():
            return False
        if spec.port is None:
            return True
        if isinstance(spec.port, str):  # named port: resolved against the destination pod's container ports
            if not isinstance(dst, PodEndpoint):
                return False
            return any(n == spec.port and p == port and pr.upper() == protocol.upper() for n, p, pr in dst.ports)
        if spec.end_port:
            return spec.port <= port <= spec.end_port
        return spec.port == port

    def _direction(self, policies: list[Policy], direction: str, peer_ep: Endpoint, dst: Endpoint,
                   port: int, protocol: str) -> tuple[bool, list[str], str]:
        if not policies:
            return True, [], "not isolated (no NetworkPolicy selects it for " + direction + "), default allow"
        allowing = []
        for pol in policies:
            rules = pol.ingress if direction == "ingress" else pol.egress
            for i, rule in enumerate(rules):
                peer_ok = rule.peers is None or any(self._peer_matches(p, pol.namespace, peer_ep) for p in rule.peers)
                port_ok = rule.ports is None or any(self._port_matches(s, dst, port, protocol) for s in rule.ports)
                if peer_ok and port_ok:
                    allowing.append(f"{pol.name} {direction}[{i}]")
                    break
        names = ", ".join(p.name for p in policies)
        if allowing:
            return True, allowing, f"isolated by {names}; allowed by {', '.join(allowing)}"
        return False, [p.name for p in policies], f"isolated by {names}; no {direction} rule matches"

    def check(self, src: Endpoint, dst: Endpoint, port: int, protocol: str = "TCP") -> Verdict:
        if isinstance(src, PodEndpoint) and isinstance(dst, PodEndpoint) and src.id == dst.id and src.ref == dst.ref:
            msg = "same pod: a pod cannot block access to itself"
            return Verdict(True, True, True, msg, msg, [], [])
        if isinstance(src, PodEndpoint):
            eg_pols = [p for p in self.policies if "Egress" in p.types and self.selects(p, src)]
            eg_ok, eg_names, eg_reason = self._direction(eg_pols, "egress", dst, dst, port, protocol)
            eg_reason = f"{src.id} {eg_reason}"
        else:
            eg_ok, eg_names, eg_reason = True, [], "source is an IP outside the pod network: no egress policy applies"
        if isinstance(dst, PodEndpoint):
            in_pols = [p for p in self.policies if "Ingress" in p.types and self.selects(p, dst)]
            in_ok, in_names, in_reason = self._direction(in_pols, "ingress", src, dst, port, protocol)
            in_reason = f"{dst.id} {in_reason}"
        else:
            in_ok, in_names, in_reason = True, [], "destination is an IP: no ingress policy applies"
        return Verdict(eg_ok and in_ok, eg_ok, in_ok, eg_reason, in_reason, eg_names, in_names)

    # ------------------------------------------------------------ matrix

    def probe_ports(self, dst: PodEndpoint) -> list[tuple[int, str]]:
        """Ports worth testing: the pod's declared ports, every numeric port any policy names, and one port
        no policy names (stands in for 'any other port')."""
        ports = {(p, pr.upper()) for _n, p, pr in dst.ports}
        for pol in self.policies:
            for rule in pol.ingress + pol.egress:
                for spec in rule.ports or []:
                    if isinstance(spec.port, int):
                        ports.add((spec.port, spec.protocol.upper()))
        unused = 1
        while (unused, "TCP") in ports:
            unused += 1
        ports.add((unused, "TCP"))
        return sorted(ports)

    def reachable_ports(self, src: PodEndpoint, dst: PodEndpoint) -> list[tuple[int, str]]:
        return [(p, pr) for p, pr in self.probe_ports(dst) if self.check(src, dst, p, pr).allowed]

    def matrix(self) -> dict:
        namespaces = sorted({p.namespace for p in self.pods})
        cells: dict[str, dict[str, dict]] = {}
        for a in namespaces:
            cells[a] = {}
            for b in namespaces:
                pairs = reach = 0
                for s in (p for p in self.pods if p.namespace == a):
                    for d in (p for p in self.pods if p.namespace == b):
                        if s is d:
                            continue
                        pairs += 1
                        if self.reachable_ports(s, d):
                            reach += 1
                cells[a][b] = {"pairs": pairs, "reachable": reach}
        isolated = {}
        for p in self.pods:
            isolated[p.id] = {
                "ingress": any("Ingress" in pol.types and self.selects(pol, p) for pol in self.policies),
                "egress": any("Egress" in pol.types and self.selects(pol, p) for pol in self.policies),
            }
        return {"namespaces": namespaces, "cells": cells, "isolation": isolated}


def describe_policy(pol: Policy) -> dict:
    return {
        "name": pol.name,
        "file": pol.resource.file,
        "line": pol.resource.line,
        "selects": describe_selector(pol.pod_selector),
        "types": sorted(pol.types),
        "ingress": [
            {"from": "all" if r.peers is None else [p.describe(pol.namespace) for p in r.peers],
             "ports": "all" if r.ports is None else [s.describe() for s in r.ports]}
            for r in pol.ingress
        ],
        "egress": [
            {"to": "all" if r.peers is None else [p.describe(pol.namespace) for p in r.peers],
             "ports": "all" if r.ports is None else [s.describe() for s in r.ports]}
            for r in pol.egress
        ],
    }


