"""Precision/recall of the auditor against the generator's ground truth.

Caveat that every output repeats: the generator and the auditor were written by the
same author, so this measures internal consistency on synthetic data, not accuracy
on real clusters.
"""

from __future__ import annotations

import tempfile
from collections import defaultdict
from pathlib import Path

from . import conformance
from .audit import audit_paths
from .findings import RULES
from .generate import generate

CAVEAT = ("Synthetic data. The generator and the auditor were written by the same author, so these numbers measure "
          "internal consistency, not accuracy on real clusters.")


def _prf(tp: int, fp: int, fn: int) -> tuple[float | None, float | None]:
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    return p, r


def run(seeds: list[int], work: Path | None = None) -> dict:
    counts: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    per_seed = []
    level_total = level_ok = 0
    with tempfile.TemporaryDirectory(prefix="k8s-posture-eval-") as tmp:
        base = work if work is not None else Path(tmp)
        for seed in seeds:
            vuln_dir = base / f"seed-{seed}" / "vulnerable"
            hard_dir = base / f"seed-{seed}" / "hardened"
            truth = generate(vuln_dir, seed)
            report = audit_paths([vuln_dir / "manifests"])
            got = {f.key() for f in report.findings}
            for key in got | truth.findings:
                rule = key[0]
                if key in got and key in truth.findings:
                    counts[rule]["tp"] += 1
                elif key in got:
                    counts[rule]["fp"] += 1
                else:
                    counts[rule]["fn"] += 1
            levels = {p.pod.ref: p.level for p in report.pods}
            for ref, level in truth.pss_levels.items():
                level_total += 1
                level_ok += levels.get(ref) == level
            hard_truth = generate(hard_dir, seed, hardened=True)
            hard = audit_paths([hard_dir / "manifests"])
            hard_fp = [f.key() for f in hard.findings if f.key() not in hard_truth.findings]
            hard_levels = [p.level for p in hard.pods]
            per_seed.append({
                "seed": seed,
                "vulnerable_resources": len(report.load.resources),
                "vulnerable_pods": len(report.pods),
                "expected_findings": len(truth.findings),
                "reported_findings": len(got),
                "hardened_resources": len(hard.load.resources),
                "hardened_pods": len(hard.pods),
                "hardened_false_positives": len(hard_fp),
                "hardened_false_positive_keys": [list(k) for k in hard_fp[:20]],
                "hardened_not_restricted": sum(1 for lv in hard_levels if lv != "restricted"),
                "load_errors": len(report.load.errors) + len(hard.load.errors),
            })
    rules = []
    for rule_id in sorted(RULES):
        c = counts.get(rule_id, {"tp": 0, "fp": 0, "fn": 0})
        p, r = _prf(c["tp"], c["fp"], c["fn"])
        rules.append({"rule_id": rule_id, "category": RULES[rule_id].category, **c, "precision": p, "recall": r})
    conf = conformance.run()
    return {
        "caveat": CAVEAT,
        "seeds": seeds,
        "rules": rules,
        "pss_level_accuracy": {"correct": level_ok, "total": level_total},
        "per_seed": per_seed,
        "netpol_conformance": {
            "passed": sum(1 for _, ok, _ in conf if ok),
            "total": len(conf),
            "failures": [{"scenario": c.scenario, "src": c.src, "dst": c.dst, "port": c.port, "claim": c.claim,
                          "why": why} for c, ok, why in conf if not ok],
        },
    }


def _pct(x: float | None) -> str:
    return "n/a" if x is None else f"{x:.3f}"


def to_markdown(result: dict) -> str:
    lines = [f"> {result['caveat']}", "", f"Seeds: {', '.join(map(str, result['seeds']))}", ""]
    lines += ["| Rule | Category | TP | FP | FN | Precision | Recall |", "|---|---|---:|---:|---:|---:|---:|"]
    for r in result["rules"]:
        lines.append(f"| {r['rule_id']} | {r['category']} | {r['tp']} | {r['fp']} | {r['fn']} | "
                     f"{_pct(r['precision'])} | {_pct(r['recall'])} |")
    tp = sum(r["tp"] for r in result["rules"])
    fp = sum(r["fp"] for r in result["rules"])
    fn = sum(r["fn"] for r in result["rules"])
    p, rc = _prf(tp, fp, fn)
    lines.append(f"| **all** | | {tp} | {fp} | {fn} | {_pct(p)} | {_pct(rc)} |")
    lv = result["pss_level_accuracy"]
    lines += ["", f"PSS level per pod (privileged / baseline / restricted) matched truth: "
                  f"{lv['correct']}/{lv['total']}",
              "", "| Seed | Vulnerable resources | Pods | Expected | Reported | Hardened resources | Hardened pods "
              "| Hardened FPs | Hardened pods not restricted |", "|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for s in result["per_seed"]:
        lines.append(f"| {s['seed']} | {s['vulnerable_resources']} | {s['vulnerable_pods']} | "
                     f"{s['expected_findings']} | {s['reported_findings']} | {s['hardened_resources']} | "
                     f"{s['hardened_pods']} | {s['hardened_false_positives']} | {s['hardened_not_restricted']} |")
    nc = result["netpol_conformance"]
    lines += ["", "NetworkPolicy conformance (cases from the documented examples): "
                  f"{nc['passed']}/{nc['total']} passed"]
    for f in nc["failures"]:
        lines.append(f"- FAIL {f['scenario']}: {f['src']} -> {f['dst']}:{f['port']} ({f['claim']})")
    return "\n".join(lines) + "\n"
