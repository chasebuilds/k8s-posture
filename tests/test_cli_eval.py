from __future__ import annotations

import json
import re

from k8s_posture.cli import main
from k8s_posture.evaluate import run
from k8s_posture.generate import generate


def test_generate_is_deterministic_and_synthetic(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    generate(a, 5)
    generate(b, 5)
    files_a = sorted(p.relative_to(a).as_posix() for p in a.rglob("*") if p.is_file())
    files_b = sorted(p.relative_to(b).as_posix() for p in b.rglob("*") if p.is_file())
    assert files_a == files_b
    for rel in files_a:
        assert (a / rel).read_bytes() == (b / rel).read_bytes()
        text = (a / rel).read_text(encoding="utf-8")
        for host in re.findall(r"[a-z0-9.-]+\.(?:com|net|org|io|dev|cloud)", text):
            assert host.endswith(("example.com", "k8s.io", "kubernetes.io")), host
        assert "docker.io" not in text and "gcr.io" not in text


def test_eval_three_seeds_and_hardened_sets(tmp_path):
    result = run([1, 2, 3], tmp_path)
    assert result["netpol_conformance"]["failures"] == []
    assert result["pss_level_accuracy"]["correct"] == result["pss_level_accuracy"]["total"]
    for s in result["per_seed"]:
        assert s["hardened_false_positives"] == 0
        assert s["hardened_not_restricted"] == 0
        assert s["load_errors"] == 0
    covered = {r["rule_id"] for r in result["rules"] if r["tp"]}
    assert len(covered) == len(result["rules"])  # every rule is exercised by the generator
    assert all(r["fp"] == 0 and r["fn"] == 0 for r in result["rules"])


def test_cli_scan_formats_and_exit_codes(tmp_path, capsys):
    generate(tmp_path / "g", 1)
    manifests = str(tmp_path / "g" / "manifests")
    assert main(["scan", manifests]) == 0
    assert main(["scan", manifests, "--fail-on", "critical"]) == 1
    out = tmp_path / "r.sarif"
    assert main(["scan", manifests, "-f", "sarif", "-o", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["version"] == "2.1.0"
    html = tmp_path / "r.html"
    assert main(["scan", manifests, "-f", "html", "-o", str(html), "--min-severity", "high"]) == 0
    assert "<svg" in html.read_text(encoding="utf-8")
    capsys.readouterr()
    assert main(["pss", manifests]) == 0
    assert "restricted" in capsys.readouterr().out


def test_cli_reach_and_rbac(tmp_path, capsys):
    generate(tmp_path / "g", 1)
    m = str(tmp_path / "g" / "manifests")
    truth = json.loads((tmp_path / "g" / "truth.json").read_text(encoding="utf-8"))
    pods = sorted(truth["pss_levels"])
    src_ns, src_name = pods[0].split("/")[1:]
    capsys.readouterr()
    code = main(["reach", m, "--from", f"{src_ns}/{src_name}", "--to", "198.51.100.7", "--port", "443"])
    out = capsys.readouterr().out
    assert code == 3 and out.startswith("NO:") and "default-deny-all" in out
    assert main(["reach", m, "--from", "nowhere/x", "--to", "198.51.100.7", "--port", "1"]) == 2
    path_subject = next(f["detail"] for f in truth["findings"] if f["rule_id"] == "RBAC-ESCALATION-PATH")
    kind, _, rest = path_subject.partition(":")
    arg = f"sa:{rest}" if kind == "ServiceAccount" else f"{kind.lower()}:{rest}"
    capsys.readouterr()
    assert main(["rbac", m, "--subject", arg]) == 0
    out = capsys.readouterr().out
    assert "escalation paths (1)" in out or "escalation paths (2)" in out
    assert main(["rbac", m, "--subject", "nonsense"]) == 2
    assert main(["matrix", m, "-f", "json"]) == 0


def test_missing_input_is_an_error(tmp_path, capsys):
    assert main(["scan", str(tmp_path / "absent")]) == 2
    assert "input not found" in capsys.readouterr().err
