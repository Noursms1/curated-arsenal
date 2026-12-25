"""Generate the route table in docs/API.md from the routes the app registers.

The table used to be typed by hand, and it drifted the way a typed table does:
on 26 December it listed 46 of the app's 85 routes, with all six Bugcrowd
routes, the artefacts surface, validate, history, sessions and the step routes
missing. Nothing failed, because nothing compared the document with the code.

So the table is not typed. This script reads `app.py`'s `@app.route` decorators,
takes each route's gate from the decorator beside it, and writes the table
between two markers in `docs/API.md`.
`tests/test_api_routes_documented.py` fails when the block and the routes
disagree, which is what makes a new route without a regenerated document a red
build rather than a slow drift.

A route's gate is the decorator that wraps it, and the decorator is the fact:
`@tool_route(..., costly=True)` needs a key and spends the caller's quota,
`costly=False` needs a key and does not, `@open_route` needs no key, `@form_route`
is a public form, `@admin_route` needs the admin secret. A route with no gate
decorator says so instead of being left out.
"""

from __future__ import annotations

import argparse
import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "app.py"
DOC = ROOT / "docs" / "API.md"

BEGIN = "<!-- routes:begin -->"
END = "<!-- routes:end -->"

GATES = {
    "tool_route": "key",
    "open_route": "open",
    "form_route": "form",
    "admin_route": "admin",
}


def _decorator_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return None


def _costly(node: ast.AST) -> bool | None:
    if not isinstance(node, ast.Call):
        return None
    for keyword in node.keywords:
        if keyword.arg == "costly" and isinstance(keyword.value, ast.Constant):
            return bool(keyword.value.value)
    return None


def routes(path: Path = APP) -> list[dict]:
    """Every @app.route in the module, in source order, with its gate."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: list[dict] = []
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        paths: list[str] = []
        methods: list[str] = []
        gate = None
        costly = None
        for decorator in node.decorator_list:
            name = _decorator_name(decorator)
            if name == "route":
                if decorator.args and isinstance(decorator.args[0], ast.Constant):
                    paths.append(str(decorator.args[0].value))
                for keyword in decorator.keywords:
                    if keyword.arg == "methods" and isinstance(keyword.value, ast.List):
                        methods = [str(e.value) for e in keyword.value.elts if isinstance(e, ast.Constant)]
            elif name in GATES:
                gate = GATES[name]
                costly = _costly(decorator)
        for route_path in paths:
            found.append({
                "path": route_path,
                "methods": methods or ["GET"],
                "gate": gate or "none",
                "costly": costly,
                "view": node.name,
            })
    return found


def render(found: list[dict] | None = None) -> str:
    found = routes() if found is None else found
    lines = [
        BEGIN,
        "",
        "| route | gate | spends quota |",
        "| --- | --- | --- |",
    ]
    for route in found:
        method = " / ".join(route["methods"])
        spends = ""
        if route["gate"] == "key":
            spends = "yes" if route["costly"] else "no"
        lines.append("| `%s %s` | %s | %s |" % (method, route["path"], route["gate"], spends))
    lines += [
        "",
        "%d routes, generated from `app.py` by `scripts/api_routes.py`. A route added without"
        % len(found),
        "running `python scripts/api_routes.py --write` fails `tests/test_api_routes_documented.py`.",
        "",
        END,
    ]
    return "\n".join(lines)


def current_block(text: str) -> str:
    if BEGIN not in text or END not in text:
        raise SystemExit("docs/API.md has no %s ... %s block" % (BEGIN, END))
    start = text.index(BEGIN)
    end = text.index(END, start) + len(END)
    return text[start:end]


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="rewrite the block in docs/API.md")
    args = parser.parse_args(argv)

    rendered = render()
    text = DOC.read_text(encoding="utf-8")
    if args.write:
        if rendered == current_block(text):
            print("docs/API.md already carries the routes the app registers")
            return 0
        start = text.index(BEGIN)
        end = text.index(END, start) + len(END)
        DOC.write_text(text[:start] + rendered + text[end:], encoding="utf-8")
        print("wrote the route block in docs/API.md")
        return 0
    if rendered != current_block(text):
        print("docs/API.md's route block is not the routes the app registers", file=sys.stderr)
        return 1
    print("docs/API.md's route block matches app.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
