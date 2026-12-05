from __future__ import annotations

import json
import re

import pytest

from k8s_posture.audit import audit_paths
from k8s_posture.findings import RULES
from k8s_posture.generate import generate
from k8s_posture.html_report import render_html
from k8s_posture.output import render_json, render_sarif, render_text


@pytest.fixture(scope="module")
def report(tmp_path_factory):
    out = tmp_path_factory.mktemp("gen")
    generate(out, 2)
    return audit_paths([out / "manifests"])


def test_sarif_2_1_0_shape(report):
    doc = json.loads(render_sarif(report, report.findings))
    assert doc["version"] == "2.1.0"
    assert doc["$schema"].endswith("sarif-2.1.0.json")
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "k8s-posture"
    ids = [r["id"] for r in driver["rules"]]
    assert ids == sorted(RULES)
    for r in driver["rules"]:
        assert r["shortDescription"]["text"] and r["defaultConfiguration"]["level"] in ("error", "warning", "note")
    assert len(run["results"]) == len(report.findings)
    for res in run["results"]:
        assert driver["rules"][res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["level"] in ("error", "warning", "note")
        loc = res["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uriBaseId"] == "SRCROOT"
        assert not re.match(r"^[A-Za-z]:|^/", loc["artifactLocation"]["uri"])
        assert loc["region"]["startLine"] >= 1
        assert res["partialFingerprints"]["k8sPosture/v1"]


def test_json_output_round_trips(report):
    data = json.loads(render_json(report, report.findings))
    assert data["summary"]["findings"] == len(report.findings)
    assert {"subjects", "notes"} <= set(data["rbac"])
    assert data["network"]["matrix"]["namespaces"]
    assert data["tool"]["pss_version"].startswith("Kubernetes v1.37")


def test_html_is_self_contained_with_svg_and_themes(report):
    page = render_html(report, report.findings)
    assert "http://" not in page and "https://" not in page
    assert "<link" not in page and "@import" not in page and "src=" not in page
    assert page.count("<svg") >= 2
    assert 'aria-label="RBAC graph"' in page and 'aria-label="Namespace reachability matrix"' in page
    assert "prefers-color-scheme: dark" in page and ':root[data-theme="dark"]' in page
    assert "backdrop-filter" in page


def test_no_absolute_paths_or_em_dashes_in_any_output(report, tmp_path):
    em = chr(0x2014)
    for render in (render_text, render_json, render_sarif, render_html):
        text = render(report, report.findings)
        assert em not in text
        assert str(tmp_path.parent.parent) not in text
        assert not re.search(r"\b[A-Za-z]:[\\/]{1,2}[A-Za-z]|/home/", text)


def test_text_output_lists_locations(report):
    text = render_text(report, report.findings)
    first = report.findings[0]
    assert f"{first.file}:{first.line}:" in text
