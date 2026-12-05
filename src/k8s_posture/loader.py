"""Load manifest files into Resource objects with source file and line numbers.

PyYAML's SafeLoader is extended so every mapping remembers the line it starts on
and the line of each of its keys. JSON is parsed by the same loader (JSON is a
YAML subset for practical manifests), so JSON findings get lines too.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

MANIFEST_SUFFIXES = (".yaml", ".yml", ".json")

CLUSTER_SCOPED_KINDS = frozenset(
    {
        "Namespace",
        "Node",
        "PersistentVolume",
        "ClusterRole",
        "ClusterRoleBinding",
        "CustomResourceDefinition",
        "StorageClass",
        "PriorityClass",
        "ValidatingWebhookConfiguration",
        "MutatingWebhookConfiguration",
        "CertificateSigningRequest",
        "IngressClass",
        "RuntimeClass",
        "APIService",
    }
)

# Kind -> key path from the object root to the pod template (metadata + spec).
POD_TEMPLATE_PATHS: dict[str, tuple[str, ...]] = {
    "Pod": (),
    "Deployment": ("spec", "template"),
    "StatefulSet": ("spec", "template"),
    "DaemonSet": ("spec", "template"),
    "ReplicaSet": ("spec", "template"),
    "ReplicationController": ("spec", "template"),
    "Job": ("spec", "template"),
    "CronJob": ("spec", "jobTemplate", "spec", "template"),
}


class LineDict(dict):
    """A dict that knows the 1-based line of itself and of each key."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.line = 0
        self.key_lines: dict[Any, int] = {}

    def line_of(self, key: Any) -> int:
        return self.key_lines.get(key, self.line)


class LineList(list):
    """A list that knows the 1-based line it starts on."""

    def __init__(self, *args: Any) -> None:
        super().__init__(*args)
        self.line = 0


class _LineLoader(yaml.SafeLoader):
    pass


def _construct_map(loader: _LineLoader, node: yaml.MappingNode):
    data = LineDict()
    data.line = node.start_mark.line + 1
    yield data
    data.update(loader.construct_mapping(node))
    for key_node, _ in node.value:
        if isinstance(key_node, yaml.ScalarNode):
            try:
                key = loader.construct_object(key_node)
            except yaml.YAMLError:
                continue
            if isinstance(key, (str, int, bool)) and key not in data.key_lines:
                data.key_lines[key] = key_node.start_mark.line + 1


def _construct_seq(loader: _LineLoader, node: yaml.SequenceNode):
    data = LineList()
    data.line = node.start_mark.line + 1
    yield data
    data.extend(loader.construct_sequence(node))


_LineLoader.add_constructor("tag:yaml.org,2002:map", _construct_map)
_LineLoader.add_constructor("tag:yaml.org,2002:seq", _construct_seq)


@dataclass
class Resource:
    kind: str
    api_version: str
    name: str
    namespace: str | None
    obj: dict
    file: str
    line: int

    @property
    def ref(self) -> str:
        if self.namespace is None:
            return f"{self.kind}/{self.name}"
        return f"{self.kind}/{self.namespace}/{self.name}"

    @property
    def metadata(self) -> dict:
        md = self.obj.get("metadata")
        return md if isinstance(md, dict) else {}

    @property
    def labels(self) -> dict:
        lab = self.metadata.get("labels")
        return {str(k): str(v) for k, v in lab.items()} if isinstance(lab, dict) else {}


@dataclass
class LoadError:
    file: str
    line: int
    message: str


@dataclass
class LoadResult:
    resources: list[Resource] = field(default_factory=list)
    errors: list[LoadError] = field(default_factory=list)
    files: list[str] = field(default_factory=list)


def line_of(obj: Any, key: Any = None, default: int = 0) -> int:
    if isinstance(obj, LineDict):
        return obj.line_of(key) if key is not None else obj.line
    if isinstance(obj, LineList):
        return obj.line
    return default


def dig(obj: Any, *keys: Any) -> Any:
    """Follow keys/indices through nested dicts and lists, returning None when missing."""
    cur = obj
    for key in keys:
        if isinstance(cur, dict):
            cur = cur.get(key)
        elif isinstance(cur, list) and isinstance(key, int) and 0 <= key < len(cur):
            cur = cur[key]
        else:
            return None
    return cur


def dig_line(obj: Any, *keys: Any) -> tuple[Any, int]:
    """Like dig, but also return the line of the deepest key found."""
    cur, line = obj, line_of(obj)
    for key in keys:
        if isinstance(cur, dict) and key in cur:
            line = line_of(cur, key, line) or line
            cur = cur[key]
        elif isinstance(cur, list) and isinstance(key, int) and 0 <= key < len(cur):
            cur = cur[key]
            line = line_of(cur, default=line) or line
        else:
            return None, line
    return cur, line


def display_path(path: Path, root: Path | None) -> str:
    """A relative, forward-slash path for reports. Never an absolute local path."""
    resolved = path.resolve()
    try:
        return resolved.relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        pass
    if root is not None:
        try:
            return (Path(root.name) / resolved.relative_to(root.resolve())).as_posix()
        except ValueError:
            pass
    return path.name


def collect_files(inputs: list[str | Path]) -> list[tuple[Path, str]]:
    """Expand files and directories into (path, display name), sorted for stable output."""
    out: dict[str, Path] = {}
    for raw in inputs:
        p = Path(raw)
        if p.is_dir():
            for child in p.rglob("*"):
                if child.is_file() and child.suffix.lower() in MANIFEST_SUFFIXES:
                    out.setdefault(display_path(child, p), child)
        elif p.is_file():
            out.setdefault(display_path(p, None), p)
        else:
            raise FileNotFoundError(f"input not found: {p.name}")
    return [(out[k], k) for k in sorted(out)]


def _expand(doc: Any, display: str, default_ns: str, result: LoadResult) -> None:
    if not isinstance(doc, dict):
        return
    kind = doc.get("kind")
    if not isinstance(kind, str):
        result.errors.append(LoadError(display, line_of(doc), "document has no kind; skipped"))
        return
    if kind.endswith("List") and isinstance(doc.get("items"), list):
        for item in doc["items"]:
            _expand(item, display, default_ns, result)
        return
    md = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    name = str(md.get("name") or md.get("generateName") or "<unnamed>")
    ns: str | None = None
    if kind not in CLUSTER_SCOPED_KINDS:
        ns = str(md.get("namespace") or default_ns)
    result.resources.append(
        Resource(
            kind=kind,
            api_version=str(doc.get("apiVersion", "")),
            name=name,
            namespace=ns,
            obj=doc,
            file=display,
            line=line_of(doc, default=1) or 1,
        )
    )


def load_text(text: str, display: str, default_ns: str = "default", result: LoadResult | None = None) -> LoadResult:
    result = result if result is not None else LoadResult()
    result.files.append(display)
    try:
        docs = list(yaml.load_all(text, Loader=_LineLoader))
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        if display.lower().endswith(".json"):
            try:
                docs = [json.loads(text)]
            except json.JSONDecodeError as jexc:
                result.errors.append(LoadError(display, jexc.lineno, f"JSON parse error: {jexc.msg}"))
                return result
        else:
            line = mark.line + 1 if mark is not None else 0
            problem = getattr(exc, "problem", None) or "invalid YAML"
            result.errors.append(LoadError(display, line, f"YAML parse error: {problem}"))
            return result
    for doc in docs:
        _expand(doc, display, default_ns, result)
    return result


def load_paths(inputs: list[str | Path], default_ns: str = "default") -> LoadResult:
    result = LoadResult()
    for path, display in collect_files(inputs):
        try:
            text = path.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as exc:
            result.errors.append(LoadError(display, 0, f"cannot read file: {type(exc).__name__}"))
            continue
        load_text(text, display, default_ns, result)
    return result


@dataclass
class PodView:
    """A pod spec, either a bare Pod or the template inside a workload."""

    resource: Resource
    meta: dict
    spec: dict
    spec_path: str

    @property
    def namespace(self) -> str:
        return self.resource.namespace or "default"

    @property
    def name(self) -> str:
        return self.resource.name

    @property
    def ref(self) -> str:
        return self.resource.ref

    @property
    def labels(self) -> dict[str, str]:
        lab = self.meta.get("labels") if isinstance(self.meta, dict) else None
        return {str(k): str(v) for k, v in lab.items()} if isinstance(lab, dict) else {}

    @property
    def annotations(self) -> dict:
        ann = self.meta.get("annotations") if isinstance(self.meta, dict) else None
        return ann if isinstance(ann, dict) else {}

    @property
    def service_account(self) -> str:
        return str(self.spec.get("serviceAccountName") or self.spec.get("serviceAccount") or "default")

    def containers(self, lists: tuple[str, ...] = ("containers", "initContainers", "ephemeralContainers")):
        """Yield (field path, list name, container dict)."""
        for list_name in lists:
            items = self.spec.get(list_name)
            if not isinstance(items, list):
                continue
            for i, c in enumerate(items):
                if isinstance(c, dict):
                    yield f"{self.spec_path}.{list_name}[{i}]", list_name, c


def pod_views(resources: list[Resource]) -> list[PodView]:
    views = []
    for res in resources:
        path = POD_TEMPLATE_PATHS.get(res.kind)
        if path is None:
            continue
        template = dig(res.obj, *path) if path else res.obj
        if not isinstance(template, dict):
            continue
        spec = template.get("spec")
        if not isinstance(spec, dict):
            continue
        meta = template.get("metadata") if isinstance(template.get("metadata"), dict) else LineDict()
        spec_path = ".".join((*path, "spec"))
        views.append(PodView(resource=res, meta=meta, spec=spec, spec_path=spec_path))
    return views
