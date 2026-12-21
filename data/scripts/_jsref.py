"""Reading a JavaScript bundle without running it: literals, functions, references.

Shared by the reverse-engineering tools that answer questions about a compiled
bundle - `bundle_extract` and `string_table_decode`. The two things every caller
needs are here:

  * `scan` - every string literal with its byte offset, and the source with
    literals and comments blanked so a keyword search cannot match inside one.
  * `reachability` - which functions a reference path from module entry reaches,
    with the chain, so "this endpoint is reachable" is a claim with a route
    attached rather than a guess about intent.

Nothing here evaluates the bundle. A literal is recovered by decoding its own
escapes, never by calling `eval`, and a chain is built from identifier references
in blanked source, never from an execution trace.
"""

from __future__ import annotations

import re

# Callees whose argument is a destination. A literal handed to one of these is a
# request site; a literal handed to console.log is not, and reporting it as an
# endpoint is how a bundle review produces fifty findings that mean nothing.
CALLS = (
    "fetch", "axios", "axios.get", "axios.post", "axios.put", "axios.delete",
    "axios.patch", "axios.request", "$http", "$.ajax", "$.get", "$.post",
    "request", "got", "superagent", "XMLHttpRequest", "sendBeacon", "WebSocket",
    "EventSource", "io", "apollo", "graphql",
)

FUNC_DECL = re.compile(r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\(")
FUNC_ASSIGN = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?"
    r"(?:function\b|\([^)]{0,200}\)\s*=>|[A-Za-z_$][\w$]*\s*=>)"
)
PROP_FUNC = re.compile(
    r"([A-Za-z_$][\w$]*)\s*:\s*(?:async\s*)?(?:function\b|\([^)]{0,200}\)\s*=>)"
)
EXPORT_REF = re.compile(r"\bexport\s*(?:default\s*)?(?:const|let|var|function|class)?\s*([A-Za-z_$][\w$]*)")
SOURCE_MAP = re.compile(r"[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)")
STRING_TABLE = re.compile(r"\b(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=\s*\[\s*['\"]", re.S)
ESCAPE = re.compile(r"\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|.)", re.S)
PLACEHOLDER = re.compile(r"\$\{[^}]{0,200}\}|%[sd]|\{[A-Za-z_$][\w$]*\}")


def line_col(text, offset):
    line = text.count("\n", 0, offset) + 1
    column = offset - (text.rfind("\n", 0, offset) + 1) + 1
    return {"line": line, "column": column, "offset": offset}


def unescape(raw):
    """A literal as the runtime sees it, without evaluating anything."""
    def replace(match):
        body = match.group(1)
        if body.startswith("x") and len(body) == 3:
            return chr(int(body[1:], 16))
        if body.startswith("u") and len(body) == 5:
            return chr(int(body[1:], 16))
        return {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v"}.get(body, body)
    return ESCAPE.sub(replace, raw)


# A `/` starts a regular expression when the last thing before it cannot end an
# expression. Reading regex bodies as code is how jQuery's selectors turn into
# fifty "endpoints": the body is full of `+` and identifiers, and a fold that
# walks them invents paths out of a pattern.
REGEX_PRECEDERS = set("(,=:[!&|?{};+-*%<>~^\n")


def _starts_regex(text, index):
    back = index - 1
    while back >= 0 and text[back] in " \t\r":
        back -= 1
    if back < 0:
        return True
    previous = text[back]
    if previous in REGEX_PRECEDERS:
        return True
    # After a keyword such as return or typeof, a slash is a regex.
    word = text[max(0, back - 8):back + 1]
    return bool(re.search(r"\b(?:return|typeof|instanceof|case|in|of|new|delete|void)$", word))


def scan(text):
    """Every string literal with its offset, and the code with literals blanked.

    One pass, because a bundle is megabytes and a regex over quoted text with
    escapes backtracks; the offsets survive the pass so a report can point at the
    literal instead of describing it.
    """
    literals = []
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j):
                out[k] = " "
            i = j
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
        elif ch == "/" and _starts_regex(text, i):
            j = i + 1
            in_class = False
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == "[":
                    in_class = True
                elif text[j] == "]":
                    in_class = False
                elif text[j] == "/" and not in_class:
                    break
                j += 1
            for k in range(i, min(j + 1, n)):
                if out[k] != "\n":
                    out[k] = " "
            i = j + 1
        elif ch in "'\"`":
            quote = ch
            j = i + 1
            dynamic = False
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if quote == "`" and text.startswith("${", j):
                    dynamic = True
                if text[j] == quote:
                    break
                j += 1
            raw = text[i + 1:min(j, n)]
            literals.append({
                "offset": i,
                "quote": quote,
                "raw": raw,
                "value": unescape(raw),
                "dynamic": dynamic,
            })
            for k in range(i + 1, min(j, n)):
                if out[k] != "\n":
                    out[k] = " "
            i = j + 1
        else:
            i += 1
    return literals, "".join(out)


def matching_brace(code, start):
    """The offset of the brace that closes the one at `start`, or -1."""
    depth = 0
    for i in range(start, len(code)):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return -1


def functions(code):
    """Every named function in the bundle, with the span its body occupies."""
    found = []
    for pattern, kind in ((FUNC_DECL, "declaration"), (FUNC_ASSIGN, "assignment"), (PROP_FUNC, "property")):
        for match in pattern.finditer(code):
            name = match.group(1)
            brace = code.find("{", match.end() - 1)
            if brace < 0:
                continue
            end = matching_brace(code, brace)
            if end < 0:
                continue
            found.append({"name": name, "kind": kind, "start": match.start(), "end": end,
                          "decl_start": match.start(), "decl_end": brace})
    found.sort(key=lambda item: item["start"])
    return found


def reachability(code, table):
    """Which functions are referenced from module entry, and through what chain.

    A reference is an identifier in code (literals already blanked) outside the
    function's own declaration. Roots are references made at the top level, or
    from an export. This is a static reference walk, not an execution trace: it
    answers "can this be called", which is the honest claim.
    """
    by_name = {}
    for entry in table:
        by_name.setdefault(entry["name"], []).append(entry)

    def enclosing(offset):
        best = None
        for entry in table:
            if entry["start"] <= offset <= entry["end"]:
                if best is None or entry["start"] >= best["start"]:
                    best = entry
        return best

    edges = {id(entry): set() for entry in table}
    roots = set()
    for entry in table:
        for match in re.finditer(r"\b%s\b" % re.escape(entry["name"]), code):
            pos = match.start()
            if entry["decl_start"] <= pos <= entry["decl_end"]:
                continue
            owner = enclosing(pos)
            if owner is entry:
                continue
            if owner is None:
                roots.add(id(entry))
            else:
                edges[id(owner)].add(id(entry))
    for match in EXPORT_REF.finditer(code):
        for entry in by_name.get(match.group(1), []):
            roots.add(id(entry))

    by_id = {id(entry): entry for entry in table}
    chains = {}
    queue = [(root, [by_id[root]["name"]]) for root in roots]
    while queue:
        node, chain = queue.pop(0)
        if node in chains and len(chains[node]) <= len(chain):
            continue
        chains[node] = chain
        for child in edges.get(node, ()):
            if child not in chains:
                queue.append((child, chain + [by_id[child]["name"]]))
    return chains, enclosing


def call_before(code, offset, window=120):
    """The callee the literal is handed to, if one is within reach of it."""
    head = code[max(0, offset - window):offset]
    best = None
    for name in CALLS:
        pos = head.rfind(name)
        if pos < 0:
            continue
        between = head[pos + len(name):]
        if between.strip(" \t\r\n(.,") != "":
            continue
        if best is None or pos > best[0]:
            best = (pos, name)
    return best[1] if best else None


def fold(text, literal):
    """A concatenation that starts at a literal, as a template with placeholders.

    `"/api/v2/" + name + "/detail"` becomes `/api/v2/${expr}/detail`: the shape of
    the path survives, and the part that cannot be known statically is marked
    rather than dropped. Returns the folded value and the offsets of the literals
    it consumed, so the caller can report one endpoint instead of three fragments.

    A chain that starts with the expression instead of the literal is left alone -
    the literal is then not the head, and guessing where the string begins is how
    a fold invents a path.
    """
    start = literal["offset"] + len(literal["raw"]) + 2
    rest = text[start:start + 400]
    parts = [literal["value"]]
    consumed = []
    position = start
    while True:
        plus = re.match(r"\s*\+\s*", rest)
        if not plus:
            break
        rest = rest[plus.end():]
        position += plus.end()
        string = re.match(r"(['\"])((?:\\.|(?!\1).)*)\1", rest, re.S)
        if string:
            consumed.append(position)
            parts.append(unescape(string.group(2)))
            rest = rest[string.end():]
            position += string.end()
            continue
        expr = re.match(r"(?:[A-Za-z_$][\w$.]*(?:\([^()]{0,80}\))?|\([^()]{0,80}\)|\d+)", rest)
        if not expr:
            break
        parts.append("${expr}")
        rest = rest[expr.end():]
        position += expr.end()
    if len(parts) < 2:
        return None
    return "".join(parts), consumed


def classify(value, literal):
    if literal["dynamic"]:
        return "template"
    if PLACEHOLDER.search(value):
        return "template"
    if re.match(r"^(?:https?:)?//[A-Za-z0-9.-]+", value):
        return "url"
    if value.startswith("/") and len(value) > 1 and " " not in value:
        return "path"
    return "other"


def printable(value, minimum=0.85):
    """Whether a decoded string is text a person or an HTTP client could use."""
    if not value:
        return False
    good = sum(1 for ch in value if ch.isprintable() or ch in "\t\n")
    return (good / len(value)) >= minimum
