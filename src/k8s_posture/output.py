"""Text, JSON and SARIF 2.1.0 renderers."""

from __future__ import annotations

import hashlib
import json

from . import PSS_DOCS_VERSION, __version__
from .audit import Report
from .findings import RULES, Finding

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def render_text(report: Report, findings: list[Finding]) -> str:
    lines = [f"k8s-posture {__version__}  ({PSS_DOCS_VERSION})"]
    lines.append(f"inputs: {len(report.load.files)} files, {len(report.load.resources)} resources, "
                 f"{len(report.pods)} pod specs")
    for e in report.load.errors:
        lines.append(f"  load: {e.file}:{e.line}: {e.message}")
    c = report.counts()
    lines.append("findings: " + ", ".join(f"{k} {v}" for k, v in c.items()))
    lv = report.levels()
    lines.append("pod security: " + ", ".join(f"{k} {v}" for k, v in lv.items()))
    lines.append("")
    for f in findings:
        lines.append(f"{f.file}:{f.line}: {f.severity.upper():8} {f.rule_id}  {f.resource}"
                     + (f" [{f.detail}]" if f.detail else ""))
        lines.append(f"    {f.message}")
    if not findings:
        lines.append("no findings at or above the chosen severity")
    return "\n".join(lines) + "\n"


def render_json(report: Report, findings: list[Finding]) -> str:
    data = report.to_dict()
    data["findings"] = [f.to_dict() for f in findings]
    return json.dumps(data, indent=2, sort_keys=False) + "\n"


def _fingerprint(f: Finding) -> str:
    raw = "|".join((f.rule_id, f.resource, f.detail, f.file)).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:32]


def render_sarif(report: Report, findings: list[Finding]) -> str:
    rule_ids = sorted(RULES)
    index = {rid: i for i, rid in enumerate(rule_ids)}
    rules = []
    for rid in rule_ids:
        r = RULES[rid]
        rules.append({
            "id": r.id,
            "name": "".join(part.capitalize() for part in r.id.lower().split("-")),
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.help},
            "help": {"text": r.help},
            "defaultConfiguration": {"level": SARIF_LEVEL[r.severity]},
            "properties": {"tags": ["security", "kubernetes", r.category], "severity": r.severity},
        })
    results = []
    for f in findings:
        results.append({
            "ruleId": f.rule_id,
            "ruleIndex": index[f.rule_id],
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": f.message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.file, "uriBaseId": "SRCROOT"},
                    "region": {"startLine": max(1, f.line)},
                },
                "logicalLocations": [{"name": f.resource, "kind": "resource"}],
            }],
            "partialFingerprints": {"k8sPosture/v1": _fingerprint(f)},
            "properties": {"severity": f.severity, "resource": f.resource, "detail": f.detail},
        })
    doc = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "k8s-posture",
                "version": __version__,
                "semanticVersion": __version__,
                "rules": rules,
                "properties": {"pssVersion": PSS_DOCS_VERSION},
            }},
            "originalUriBaseIds": {"SRCROOT": {"description": {"text": "Directory the scan was run from"}}},
            "artifacts": [{"location": {"uri": f, "uriBaseId": "SRCROOT"}} for f in report.load.files],
            "results": results,
            "columnKind": "unicodeCodePoints",
        }],
    }
    return json.dumps(doc, indent=2) + "\n"
