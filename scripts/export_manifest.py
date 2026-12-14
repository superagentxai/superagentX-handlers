"""Export handlers_manifest.json: every BaseHandler subclass under superagentx_handlers.

The source is parsed with `ast` only (nothing is imported), so no handler dependencies are needed.

Each entry:
    module           module that defines the class, e.g. superagentx_handlers.google.gmail
    className        class name
    srcPath          import path agent configs use: the defining module, or the package when the
                     package's __init__.py lists the class in `__all__` (e.g. superagentx_handlers.finance)
    constructorArgs  __init__ argument names (inherited when the class has no __init__), without self/*args/**kwargs
    tools            [{name, params}] for every @tool method, including inherited ones

Usage:
    python scripts/export_manifest.py            # writes handlers_manifest.json at the repo root
    python scripts/export_manifest.py --check    # exits 1 when the committed manifest is stale
"""
import argparse
import ast
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKAGE = "superagentx_handlers"
MANIFEST_PATH = REPO_ROOT / "handlers_manifest.json"
ROOT_BASE = "BaseHandler"

# AIHandler lives in the core superagentx package, so it is recorded here as a fixed entry.
CORE_HANDLERS = [
    {
        "module": "superagentx.handler.ai",
        "className": "AIHandler",
        "srcPath": "superagentx.handler.ai",
        "constructorArgs": ["llm", "role", "story_content"],
        "tools": [{"name": "text_creation", "params": ["instruction"]}],
    }
]


def _module_name(path: Path) -> str:
    parts = list(path.relative_to(REPO_ROOT).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _arg_names(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    args = fn.args
    names = [a.arg for a in args.posonlyargs + args.args + args.kwonlyargs]
    return [n for n in names if n not in ("self", "cls")]


def _name_of(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Call):
        return _name_of(node.func)
    return None


def _parse_module(path: Path) -> tuple[list[dict], list[str] | None]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except SyntaxError as ex:
        print(f"warning: skipping {path.relative_to(REPO_ROOT)}: {ex}", file=sys.stderr)
        return [], None
    module = _module_name(path)
    classes = []
    exported = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets
        ):
            try:
                exported = [str(v) for v in ast.literal_eval(node.value)]
            except ValueError:
                exported = None
        if not isinstance(node, ast.ClassDef):
            continue
        init_args = None
        tools = []
        for item in node.body:
            if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if item.name == "__init__":
                init_args = _arg_names(item)
            if any(_name_of(d) == "tool" for d in item.decorator_list):
                tools.append({"name": item.name, "params": _arg_names(item)})
        classes.append({
            "module": module,
            "className": node.name,
            "bases": [b for b in (_name_of(base) for base in node.bases) if b],
            "initArgs": init_args,
            "tools": tools,
        })
    return classes, exported


def build_manifest() -> list[dict]:
    classes: list[dict] = []
    package_exports: dict[str, list[str]] = {}
    for path in sorted((REPO_ROOT / PACKAGE).rglob("*.py")):
        found, exported = _parse_module(path)
        classes.extend(found)
        if path.name == "__init__.py" and exported:
            package_exports[_module_name(path)] = exported

    by_name: dict[str, list[dict]] = {}
    for cls in classes:
        by_name.setdefault(cls["className"], []).append(cls)

    def resolve_base(cls: dict, base: str) -> dict | None:
        candidates = by_name.get(base) or []
        same_module = [c for c in candidates if c["module"] == cls["module"]]
        if same_module:
            return same_module[0]
        return candidates[0] if candidates else None

    def lineage(cls: dict, seen: frozenset = frozenset()) -> list[dict] | None:
        """Returns [cls, parent, ...] up to BaseHandler, or None when cls is not a handler."""
        key = (cls["module"], cls["className"])
        if key in seen:
            return None
        for base in cls["bases"]:
            if base == ROOT_BASE:
                return [cls]
            parent = resolve_base(cls, base)
            if parent is not None:
                chain = lineage(parent, seen | {key})
                if chain:
                    return [cls] + chain
        return None

    def src_path(cls: dict) -> str:
        module = cls["module"]
        parts = module.split(".")
        for depth in range(len(parts), 1, -1):
            package = ".".join(parts[:depth])
            if cls["className"] in package_exports.get(package, []):
                return package
        return module

    manifest = []
    for cls in classes:
        chain = lineage(cls)
        if not chain:
            continue
        tools: dict[str, dict] = {}
        for ancestor in reversed(chain):
            for t in ancestor["tools"]:
                tools[t["name"]] = t
        init_args = next((c["initArgs"] for c in chain if c["initArgs"] is not None), [])
        manifest.append({
            "module": cls["module"],
            "className": cls["className"],
            "srcPath": src_path(cls),
            "constructorArgs": init_args,
            "tools": sorted(tools.values(), key=lambda t: t["name"]),
        })
    manifest.extend(CORE_HANDLERS)
    return sorted(manifest, key=lambda e: (e["srcPath"], e["className"]))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail when the committed manifest is stale")
    args = parser.parse_args()
    content = json.dumps(build_manifest(), indent=2) + "\n"
    if args.check:
        current = MANIFEST_PATH.read_text(encoding="utf-8") if MANIFEST_PATH.exists() else ""
        if current != content:
            print(f"{MANIFEST_PATH.name} is stale; run scripts/export_manifest.py", file=sys.stderr)
            return 1
        return 0
    MANIFEST_PATH.write_text(content, encoding="utf-8")
    print(f"wrote {len(json.loads(content))} handlers to {MANIFEST_PATH.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
