"""Command line interface. Every command works on files only; nothing talks to a cluster."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import PSS_DOCS_VERSION, __version__
from .audit import audit_paths
from .findings import RULES, SEVERITIES, SEVERITY_RANK


def _write(text: str, out: str | None) -> None:
    if out:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def cmd_scan(args: argparse.Namespace) -> int:
    report = audit_paths(args.paths, args.namespace)
    findings = report.filtered(args.min_severity)
    if args.format == "json":
        from .output import render_json
        text = render_json(report, findings)
    elif args.format == "sarif":
        from .output import render_sarif
        text = render_sarif(report, findings)
    elif args.format == "html":
        from .html_report import render_html
        text = render_html(report, findings)
    else:
        from .output import render_text
        text = render_text(report, findings)
    _write(text, args.output)
    if args.fail_on:
        floor = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK[f.severity] >= floor for f in findings):
            return 1
    return 0


def cmd_pss(args: argparse.Namespace) -> int:
    report = audit_paths(args.paths, args.namespace)
    if args.format == "json":
        _write(json.dumps([p.to_dict() for p in report.pods], indent=2) + "\n", args.output)
        return 0
    lines = [f"Pod Security Standards ({PSS_DOCS_VERSION})"]
    for p in report.pods:
        lines.append(f"{p.level:10} {p.pod.ref}  ({p.pod.resource.file}:{p.pod.resource.line})"
                     + ("  [windows]" if p.windows else ""))
        for cid, vs in p.failures.items():
            lines.append(f"    {cid}: " + "; ".join(f"{v.path} (line {v.line})" for v in vs[:4]))
    _write("\n".join(lines) + "\n", args.output)
    return 0


def cmd_rbac(args: argparse.Namespace) -> int:
    from .rbac import TERMINAL_TEXT, parse_subject

    report = audit_paths(args.paths, args.namespace)
    model = report.rbac
    if args.subject:
        try:
            subject = parse_subject(args.subject)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        caps = model.capabilities(subject)
        paths = model.escalation_paths(subject)
        if args.format == "json":
            data = {
                "subject": subject.id,
                "grants": [g.explain() for g in model.grants_for(subject)],
                "capabilities": [{"rule_id": c.rule_id, "scope": c.scope} for c in caps],
                "escalation_paths": [{"hops": [h.target.id for h in p.hops], "terminal": p.terminal.rule_id,
                                      "explanation": p.explain()} for p in paths],
            }
            _write(json.dumps(data, indent=2) + "\n", args.output)
            return 0
        lines = [f"subject {subject.id}"]
        grants = model.grants_for(subject)
        lines.append(f"  grants ({len(grants)}):")
        lines += [f"    {g.explain()}" for g in grants] or ["    none"]
        lines.append("  risky capabilities:")
        lines += [f"    {c.rule_id} ({'cluster-wide' if c.scope == '*' else c.scope})" for c in caps] or ["    none"]
        term = model.terminal(subject)
        if term:
            lines.append(f"  already holds {TERMINAL_TEXT[term.rule_id]}")
        lines.append(f"  escalation paths ({len(paths)}):")
        for i, p in enumerate(paths, 1):
            lines.append(f"    path {i}:")
            lines += [f"      {step}" for step in p.explain()]
        if not paths:
            lines.append("    none found")
        _write("\n".join(lines) + "\n", args.output)
        return 0
    data = model.to_dict()
    if args.format == "json":
        _write(json.dumps(data, indent=2) + "\n", args.output)
        return 0
    lines = []
    for s in data["subjects"]:
        if not s["capabilities"] and not s["escalation_paths"]:
            continue
        caps = ", ".join(f"{c['rule_id']}@{'cluster' if c['scope'] == '*' else c['scope']}" for c in s["capabilities"])
        lines.append(f"{s['subject']}: {caps or 'no direct risky capability'}")
        for p in s["escalation_paths"]:
            lines.append("    path: " + " -> ".join([s["subject"], *p["hops"]]) + f" => {p['terminal']}")
    for n in data["notes"]:
        lines.append(f"note: {n}")
    _write("\n".join(lines or ["no risky RBAC capabilities found"]) + "\n", args.output)
    return 0


def cmd_reach(args: argparse.Namespace) -> int:
    report = audit_paths(args.paths, args.namespace)
    net = report.net
    try:
        src, dst = net.find(args.src), net.find(args.dst)
    except KeyError as exc:
        print(f"error: {exc.args[0]}", file=sys.stderr)
        return 2
    verdict = net.check(src, dst, args.port, args.protocol)
    if args.format == "json":
        _write(json.dumps({"from": src.id, "to": dst.id, "port": args.port, "protocol": args.protocol,
                           **verdict.to_dict()}, indent=2) + "\n", args.output)
    else:
        word = "YES" if verdict.allowed else "NO"
        lines = [f"{word}: {src.id} -> {dst.id} {args.protocol}/{args.port}"] + [f"  {x}" for x in verdict.explain()]
        _write("\n".join(lines) + "\n", args.output)
    return 0 if verdict.allowed else 3


def cmd_matrix(args: argparse.Namespace) -> int:
    report = audit_paths(args.paths, args.namespace)
    m = report.net.matrix()
    if args.format == "json":
        _write(json.dumps(m, indent=2) + "\n", args.output)
        return 0
    ns = m["namespaces"]
    width = max([len(n) for n in ns] + [8])
    lines = ["from \\ to".ljust(width) + "  " + "  ".join(n[:10].rjust(10) for n in ns)]
    for a in ns:
        row = [f"{m['cells'][a][b]['reachable']}/{m['cells'][a][b]['pairs']}".rjust(10) for b in ns]
        lines.append(a.ljust(width) + "  " + "  ".join(row))
    lines.append("cells: pod pairs that can connect on at least one probed port / all pod pairs")
    _write("\n".join(lines) + "\n", args.output)
    return 0


def cmd_generate(args: argparse.Namespace) -> int:
    from .generate import generate

    truth = generate(Path(args.out), args.seed, hardened=args.hardened)
    print(f"wrote synthetic manifests to {Path(args.out).name}/manifests and truth.json "
          f"({len(truth.findings)} expected findings, {len(truth.pss_levels)} pods)")
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    from .evaluate import run, to_markdown

    result = run(args.seeds, Path(args.work) if args.work else None)
    _write(json.dumps(result, indent=2) + "\n" if args.format == "json" else to_markdown(result), args.output)
    bad = any(r["fp"] or r["fn"] for r in result["rules"]) or result["netpol_conformance"]["failures"]
    return 1 if bad else 0


def cmd_rules(args: argparse.Namespace) -> int:
    lines = [f"{r.id:28} {r.severity:8} {r.category:15} {r.title}" for r in RULES.values()]
    _write("\n".join(lines) + "\n", None)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="k8s-posture", description="Offline Kubernetes manifest security auditor.")
    p.add_argument("--version", action="version", version=f"k8s-posture {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def common(sp: argparse.ArgumentParser, formats: tuple[str, ...] = ("text", "json")) -> None:
        sp.add_argument("paths", nargs="+", help="manifest files or directories (.yaml, .yml, .json)")
        sp.add_argument("-n", "--namespace", default="default", help="namespace for objects that omit one")
        sp.add_argument("-f", "--format", choices=formats, default="text")
        sp.add_argument("-o", "--output", help="write to this file instead of stdout")

    s = sub.add_parser("scan", help="run every check")
    common(s, ("text", "json", "sarif", "html"))
    s.add_argument("--min-severity", choices=SEVERITIES, default="low")
    s.add_argument("--fail-on", choices=SEVERITIES, help="exit 1 if a finding at or above this severity exists")
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("pss", help="Pod Security Standards level per pod")
    common(s)
    s.set_defaults(func=cmd_pss)

    s = sub.add_parser("rbac", help="RBAC capabilities and escalation paths")
    common(s)
    s.add_argument("--subject", help="sa:NAMESPACE/NAME, user:NAME, group:NAME or system:serviceaccount:NS:NAME")
    s.set_defaults(func=cmd_rbac)

    s = sub.add_parser("reach", help="can A reach B on port P? (exit 0 yes, 3 no)")
    common(s)
    s.add_argument("--from", dest="src", required=True, help="NAMESPACE/NAME of a pod or workload, or an IP")
    s.add_argument("--to", dest="dst", required=True, help="NAMESPACE/NAME of a pod or workload, or an IP")
    s.add_argument("--port", type=int, required=True)
    s.add_argument("--protocol", default="TCP", choices=("TCP", "UDP", "SCTP"))
    s.set_defaults(func=cmd_reach)

    s = sub.add_parser("matrix", help="namespace to namespace reachability matrix")
    common(s)
    s.set_defaults(func=cmd_matrix)

    s = sub.add_parser("generate", help="write synthetic manifests with seeded violations")
    s.add_argument("--seed", type=int, default=1)
    s.add_argument("--out", required=True)
    s.add_argument("--hardened", action="store_true", help="write a set that should produce no findings")
    s.set_defaults(func=cmd_generate)

    s = sub.add_parser("eval", help="precision/recall against generated ground truth")
    s.add_argument("--seeds", type=int, nargs="+", default=[1, 2, 3])
    s.add_argument("--work", help="keep generated files here (default: a temporary directory)")
    s.add_argument("-f", "--format", choices=("markdown", "json"), default="markdown")
    s.add_argument("-o", "--output")
    s.set_defaults(func=cmd_eval)

    s = sub.add_parser("rules", help="list rule ids")
    s.set_defaults(func=cmd_rules)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
