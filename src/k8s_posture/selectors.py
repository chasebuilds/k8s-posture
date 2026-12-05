"""Kubernetes label selector matching (matchLabels + matchExpressions)."""

from __future__ import annotations


def selector_matches(selector: dict | None, labels: dict[str, str]) -> bool:
    """An empty selector ({}) matches everything. None also matches everything here; callers that
    need "absent selects nothing" semantics check for None themselves."""
    if not selector:
        return True
    for key, value in (selector.get("matchLabels") or {}).items():
        if labels.get(str(key)) != str(value):
            return False
    for expr in selector.get("matchExpressions") or []:
        if not isinstance(expr, dict):
            return False
        key = str(expr.get("key", ""))
        op = expr.get("operator")
        values = [str(v) for v in (expr.get("values") or [])]
        if op == "In":
            if labels.get(key) not in values:
                return False
        elif op == "NotIn":
            if key in labels and labels[key] in values:
                return False
        elif op == "Exists":
            if key not in labels:
                return False
        elif op == "DoesNotExist":
            if key in labels:
                return False
        else:
            return False
    return True


def describe_selector(selector: dict | None) -> str:
    if not selector:
        return "{} (all)"
    parts = [f"{k}={v}" for k, v in sorted((selector.get("matchLabels") or {}).items())]
    for e in selector.get("matchExpressions") or []:
        if isinstance(e, dict):
            vals = ",".join(str(v) for v in e.get("values") or [])
            expr = f"{e.get('key')} {e.get('operator')}"
            parts.append(f"{expr} ({vals})" if vals else expr)
    return ", ".join(parts)
