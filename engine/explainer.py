"""The proof pack as one portable file, under the explainer contract.

A pack is a set of verdicts computed by `engine/proof_pack.py`. This module turns
one into a single HTML file a reader can open with no network: the answer first,
one panel per claim, every connection carrying a citation that resolves to a
numbered source, the weakest link drawn as a node rather than left as a table row,
the coverage block, and the refusals the pack already makes.

The contract is four keys, and they are the file's structure:

    answer        the pack's verdicts, stated before anything else
    panels        one per claim: statement, verdict, reason, chain, diagram
    sources       every cited item, numbered, with its tag and its locator
    diagram_type  sequence for a caller path, dataflow for a derivation, or none

What this file does not do, and says so in its own text: it proves the locations
it cites and nothing about execution, completeness, or the application's
behaviour. It also does not fetch anything. There is no external stylesheet, no
script, no image and no font: the style is inline and the diagrams are inline SVG.
A URL that appears inside a quoted locator stays plain text.

The renderer refuses a pack that `proof_pack.validate()` refuses, and it repeats
`proof_pack.render()`'s refusal rather than restating it: a supported finding whose
chain carries a weak link does not reach a reader as supported here either.
"""

from __future__ import annotations

import html
import json
import os
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from engine import proof_pack

#: The four keys of the explainer contract, in the order the file presents them.
CONTRACT = ("answer", "panels", "sources", "diagram_type")

#: Said in the file itself, so a reader knows what a passing build proves.
PROVES = ("This file proves the locations it cites, at the hashes it names, and nothing "
          "about execution, completeness, or how the application behaves at run time.")

#: Substrings that would make the file depend on something outside it.
EXTERNAL = ("<link", "src=", "@import", "<iframe", "<object", "<embed", "url(http")


class ExplainerError(ValueError):
    """A pack this build will not explain, with the reason named."""


def _sentence(value: Any) -> str:
    """A pack string, with its whitespace flattened for one cell of a sentence."""
    return " ".join(str(value or "").split())


def _short_tag(tag: str) -> str:
    return proof_pack._TAG_SHORT.get(tag, tag)


_LINK_ID = re.compile(r"\bL\d+\b")


def _named_in_prose(finding: Dict[str, Any], known: set) -> List[str]:
    """The link ids a panel's own words name, in the order they name them.

    The pack's link ids are one pool shared by every claim, so a claim uses a subset
    and the sequence has gaps. A reason may also name a link that is not in this
    claim's chain at all - "the value is a compiled constant (L3)" is the sample's
    case - and a reader who follows that id into the diagram has to find it there.
    """
    text = " ".join(str(finding.get(field) or "") for field in
                    ("statement", "reason", "would_change"))
    text += " " + " ".join(str(note) for note in finding.get("notes") or [])
    text += " " + " ".join(str(step.get("does") or "") for step in finding.get("steps") or [])
    found: List[str] = []
    for link_id in _LINK_ID.findall(text):
        if link_id in known and link_id not in found:
            found.append(link_id)
    return found


def _number_sources(a_pack: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    """Every link any panel cites, numbered once, in the order the panels cite them."""
    index = {item.get("id"): item for item in a_pack.get("links") or []}
    sources: List[Dict[str, Any]] = []
    number: Dict[str, int] = {}
    for finding in a_pack.get("findings") or []:
        cited = [step.get("id") for step in finding.get("chain") or []]
        cited += list(finding.get("context") or [])
        for step in finding.get("steps") or []:
            cited += list(step.get("using") or [])
        cited += _named_in_prose(finding, set(index))
        for link_id in cited:
            if link_id in number:
                continue
            link = index.get(link_id) or {}
            number[link_id] = len(sources) + 1
            sources.append({
                "n": len(sources) + 1,
                "id": link_id,
                "kind": _sentence(link.get("kind")),
                "tag": link.get("tag"),
                "shows": _sentence(link.get("shows")),
                "source": _sentence(link.get("source")),
                "locator": link.get("locator"),
                "excerpt": link.get("excerpt"),
                "sha256": link.get("sha256"),
                "inputs": list(link.get("inputs") or []),
            })
    return sources, number


def _diagram(finding: Dict[str, Any], links: Dict[str, Any],
             number: Dict[str, int]) -> Dict[str, Any]:
    """The claim's chain as a diagram: sequence for a caller path, dataflow otherwise.

    The weakest link is a node, and it is marked. That is the same fact the prose
    reason states, in the form a reader can check against the sources beside it.
    """
    type_ = "sequence" if (finding.get("requires") == "unrelated_caller"
                           or finding.get("steps")) else "dataflow"
    nodes = []
    # A supported claim has no weak link: every critical link is Arsenal's own reading,
    # run or quote, so nothing is drawn as the weakest one. The mark exists to point at
    # what decided a claim that is not supported.
    mark = finding.get("verdict") != proof_pack.SUPPORTED
    for step in finding.get("chain") or []:
        link = links.get(step.get("id")) or {}
        nodes.append({
            "id": step.get("id"),
            "tag": step.get("tag"),
            "citation": number.get(step.get("id")),
            "weakest": bool(mark and step.get("tag") == finding.get("tag")),
            "inputs": list(link.get("inputs") or []),
        })
    ids = {node["id"] for node in nodes}
    edges: List[List[str]] = []
    if type_ == "dataflow":
        for node in nodes:
            for parent in node["inputs"]:
                if parent in ids:
                    edges.append([parent, node["id"]])
    basis = "inputs" if edges else "chain_order"
    if not edges:
        edges = [[a["id"], b["id"]] for a, b in zip(nodes, nodes[1:])]
    # A link the panel's text names but its chain does not contain is drawn too, in
    # its own row and with no edge: it is named, not part of this claim, and a reader
    # following the id has to find it.
    for link_id in _named_in_prose(finding, set(links)):
        if link_id in ids or link_id in (finding.get("context") or []):
            continue
        nodes.append({"id": link_id, "tag": (links.get(link_id) or {}).get("tag"),
                      "citation": number.get(link_id), "weakest": False,
                      "role": "named", "inputs": []})
    return {"type": type_, "edge_basis": basis, "nodes": nodes, "edges": edges}


def _answer(a_pack: Dict[str, Any]) -> str:
    """The verdicts first, computed from the counts the pack already carries."""
    counts = a_pack.get("counts") or {}
    findings = a_pack.get("findings") or []
    total = len(findings)
    supported = counts.get(proof_pack.SUPPORTED, 0)
    unsupported = counts.get(proof_pack.UNSUPPORTED, 0)
    undetermined = counts.get(proof_pack.CANNOT_DETERMINE, 0)
    if total == 0:
        return "This pack carries no claim, so it answers nothing."
    if supported == total:
        return ("All %d claim%s in this pack are supported by evidence Arsenal read, ran "
                "or quoted itself. Each panel names the links it rests on, and every link "
                "carries the tag it earned."
                % (total, "" if total == 1 else "s"))
    if supported == 0:
        head = ("This pack supports none of its %d claim%s."
                % (total, "" if total == 1 else "s"))
    else:
        head = "This pack supports %d of its %d claims." % (supported, total)
    parts = []
    if unsupported:
        parts.append("%d %s contradicted by the evidence"
                     % (unsupported, "is" if unsupported == 1 else "are"))
    if undetermined:
        parts.append("%d cannot be determined from the evidence supplied" % undetermined)
    return (head + " Of the rest, " + " and ".join(parts) + ". Each panel below names the "
            "link that decides it, and what evidence would change the answer.")


def explain(a_pack: Dict[str, Any]) -> Dict[str, Any]:
    """The pack as the explainer contract's four keys, plus its coverage and limits."""
    problems = proof_pack.validate(a_pack)
    if problems:
        raise ExplainerError("refusing to explain a pack that is not one this build can "
                             "stand behind: " + "; ".join(problems))
    # The same refusal `proof_pack.render()` makes, made by calling it rather than by
    # restating the rule: a supported finding whose chain carries a weak link, or whose
    # run verdict was never walked, does not reach a reader as supported here either.
    try:
        proof_pack.render(a_pack)
    except proof_pack.PackError as exc:
        raise ExplainerError(str(exc)) from exc

    links = {item.get("id"): item for item in a_pack.get("links") or []}
    sources, number = _number_sources(a_pack)

    panels = []
    for finding in a_pack.get("findings") or []:
        chain = []
        for step in finding.get("chain") or []:
            chain.append({
                "id": step.get("id"),
                "kind": _sentence(step.get("kind")),
                "tag": step.get("tag"),
                "tag_short": _short_tag(step.get("tag") or ""),
                "shows": _sentence(step.get("shows")),
                "problem": step.get("problem"),
                "run_verdict": step.get("run_verdict"),
                "citation": number.get(step.get("id")),
                "weakest": step.get("tag") == finding.get("tag"),
            })
        steps = []
        for step in finding.get("steps") or []:
            steps.append({
                "does": _sentence(step.get("does")),
                "citations": [number.get(item) for item in step.get("using") or []],
            })
        panels.append({
            "id": finding.get("id"),
            "statement": _sentence(finding.get("statement")),
            "verdict": finding.get("verdict"),
            "verdict_meaning": proof_pack.MEANING.get(finding.get("verdict") or ""),
            "tag": finding.get("tag"),
            "tag_short": _short_tag(finding.get("tag") or ""),
            "reason": _sentence(finding.get("reason")),
            "weakest": finding.get("tag"),
            "would_change": _sentence(finding.get("would_change")),
            "class": finding.get("class"),
            "requires": finding.get("requires"),
            "chain": chain,
            "context": [{"id": item, "citation": number.get(item)}
                        for item in finding.get("context") or []],
            "steps": steps,
            "notes": [_sentence(note) for note in finding.get("notes") or []],
            "named": [{"id": link_id,
                       "citation": number.get(link_id),
                       "tag": (links.get(link_id) or {}).get("tag"),
                       "shows": _sentence((links.get(link_id) or {}).get("shows"))}
                      for link_id in _named_in_prose(finding, set(links))
                      if link_id not in {step.get("id") for step in finding.get("chain") or []}
                      and link_id not in (finding.get("context") or [])],
            "diagram": _diagram(finding, links, number),
        })

    answer = _answer(a_pack)
    hit = proof_pack._assurance(answer)
    if hit:
        raise ExplainerError("refusing to state an answer that claims %r: an explainer "
                             "reports verdicts, not assurance" % hit)

    coverage = dict(a_pack.get("coverage") or {})
    gaps = []
    for gap in a_pack.get("gaps") or []:
        gaps.append({
            "needs": _sentence(gap.get("needs")),
            "why_missing": _sentence(gap.get("why_missing")),
            "owner": _sentence(gap.get("owner")),
            "settles": _sentence(gap.get("settles")),
            "finding": gap.get("finding"),
        })

    case = a_pack.get("case") or {}
    artefact = a_pack.get("artefact") or {}
    ir = {
        "contract": list(CONTRACT),
        "case": {
            "id": _sentence(case.get("id")),
            "title": _sentence(case.get("title")),
            "notes": [_sentence(note) for note in case.get("notes") or []],
        },
        "artefact": {key: artefact.get(key) for key in
                     ("name", "package", "version_name", "sha256", "size")
                     if artefact.get(key) is not None},
        "generated_at": a_pack.get("generated_at"),
        "answer": answer,
        "panels": panels,
        "sources": sources,
        "diagram_type": (panels[0]["diagram"]["type"] if len(panels) == 1 else
                         ("sequence" if any(p["diagram"]["type"] == "sequence"
                                            for p in panels) else
                          ("dataflow" if panels else "none"))),
        "coverage": coverage,
        "limits": {
            "proves": PROVES,
            "not_said": list(proof_pack.NOT_SAID),
            "gaps": gaps,
            "ai": a_pack.get("ai") or {"used": False},
        },
    }
    return ir


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------

_STYLE = """
:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body { margin: 0 auto; max-width: 62rem; padding: 2rem 1.25rem 4rem;
  font: 16px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  color: #16181d; background: #fff; }
h1 { font-size: 1.6rem; line-height: 1.25; margin: 0 0 .35rem; }
h2 { font-size: 1.2rem; margin: 2.2rem 0 .5rem; }
h3 { font-size: 1rem; margin: 1.4rem 0 .35rem; }
p, li { margin: .4rem 0; }
small, .muted { color: #5b6270; }
.answer { border: 2px solid #16181d; border-radius: .5rem; padding: 1rem 1.1rem;
  margin: 1.2rem 0 1.6rem; font-size: 1.08rem; }
.answer .label { display: block; font-size: .75rem; letter-spacing: .08em;
  text-transform: uppercase; color: #5b6270; margin-bottom: .35rem; }
.panel { border: 1px solid #d5d9e0; border-radius: .5rem; padding: 1rem 1.1rem; margin: 1rem 0; }
.verdict { display: inline-block; font-weight: 600; padding: .1rem .45rem;
  border-radius: .3rem; border: 1px solid currentColor; font-size: .85rem; }
.v-supported { color: #146c2e; }
.v-unsupported { color: #a3231b; }
.v-cannot_determine { color: #8a5a00; }
.tag { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .82rem;
  background: #f1f3f6; border-radius: .25rem; padding: .05rem .3rem; }
.weak { border-left: 3px solid #a3231b; padding-left: .6rem; }
ol.chain { list-style: none; padding: 0; margin: .6rem 0; }
ol.chain > li { border-top: 1px solid #e6e9ee; padding: .55rem 0; }
ol.chain > li:first-child { border-top: 0; }
.cite { font-size: .78rem; vertical-align: super; text-decoration: none; color: #1b4fa8; }
table { border-collapse: collapse; width: 100%; margin: .6rem 0; font-size: .92rem; }
th, td { text-align: left; vertical-align: top; border-bottom: 1px solid #e6e9ee; padding: .4rem .5rem; }
th { font-weight: 600; }
svg { max-width: 100%; height: auto; display: block; margin: .6rem 0; }
.note { border-left: 3px solid #d5d9e0; padding-left: .6rem; color: #3a4150; }
footer { margin-top: 3rem; border-top: 1px solid #d5d9e0; padding-top: .8rem; font-size: .85rem; color: #5b6270; }
@media print { body { max-width: none; padding: 0; } .panel, .answer { break-inside: avoid; } }
""".strip()


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _svg(diagram: Dict[str, Any]) -> str:
    """The chain as inline SVG. The weakest node is filled, and every node is labelled.

    Long chains wrap: five boxes to a row, with a connector between rows. One row of
    ten boxes scaled to the page width is unreadable, which defeats the point of
    drawing the chain at all.
    """
    nodes = diagram.get("nodes") or []
    if not nodes:
        return ""
    box_w, box_h, gap, row_gap, per_row = 132, 54, 22, 30, 5
    chain_nodes = [node for node in nodes if node.get("role") != "named"]
    named_nodes = [node for node in nodes if node.get("role") == "named"]
    rows = [chain_nodes[index:index + per_row]
            for index in range(0, len(chain_nodes), per_row)]
    if named_nodes:
        rows += [named_nodes[index:index + per_row]
                 for index in range(0, len(named_nodes), per_row)]
    widest = max(len(row) for row in rows)
    width = widest * box_w + (widest - 1) * gap + 2
    height = len(rows) * box_h + (len(rows) - 1) * row_gap + 44
    position = {}
    for row_index, row in enumerate(rows):
        for column, node in enumerate(row):
            position[node["id"]] = (1 + column * (box_w + gap),
                                    10 + row_index * (box_h + row_gap))
    parts = ['<svg viewBox="0 0 %d %d" width="%d" height="%d" role="img" '
             'aria-label="%s chain: %s">'
             % (width, height, width, height,
                _e(diagram.get("type")),
                _e(", ".join("%s %s" % (n["id"], n["tag"]) for n in nodes)))]
    parts.append('<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" '
                 'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
                 '<path d="M 0 0 L 10 5 L 0 10 z" fill="#5b6270"/></marker></defs>')
    for start_id, end_id in diagram.get("edges") or []:
        if start_id not in position or end_id not in position:
            continue
        x1, y1 = position[start_id]
        x2, y2 = position[end_id]
        if y1 == y2 and x2 > x1:
            parts.append('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="#5b6270" '
                         'stroke-width="1.5" marker-end="url(#arrow)"/>'
                         % (x1 + box_w, y1 + box_h // 2, x2, y2 + box_h // 2))
        elif y2 > y1:
            # The chain continues on the row below: down from the box, along the row
            # gap, and up into the box the edge names.
            middle = y1 + box_h + row_gap // 2
            parts.append('<path d="M %d %d L %d %d L %d %d L %d %d" fill="none" '
                         'stroke="#5b6270" stroke-width="1.5" marker-end="url(#arrow)"/>'
                         % (x1 + box_w // 2, y1 + box_h, x1 + box_w // 2, middle,
                            x2 + box_w // 2, middle, x2 + box_w // 2, y2))
    for node in nodes:
        x, y = position[node["id"]]
        named = node.get("role") == "named"
        fill = "#fdecea" if node.get("weakest") else ("#ffffff" if named else "#f6f7f9")
        stroke = "#a3231b" if node.get("weakest") else "#8a919d"
        parts.append('<rect x="%d" y="%d" width="%d" height="%d" rx="6" fill="%s" '
                     'stroke="%s" stroke-width="%s"%s/>'
                     % (x, y, box_w, box_h, fill, stroke,
                        "2" if node.get("weakest") else "1",
                        ' stroke-dasharray="5 3"' if named else ""))
        parts.append('<text x="%d" y="%d" font-size="12" font-weight="600" fill="#16181d">%s</text>'
                     % (x + 8, y + 19, _e(node["id"])))
        parts.append('<text x="%d" y="%d" font-size="10" fill="#3a4150">%s</text>'
                     % (x + 8, y + 34, _e(_short_tag(node.get("tag") or "")[:26])))
        if node.get("weakest"):
            label = "weakest link"
        elif named:
            label = "named in the text, source %s" % (node.get("citation"),)
        else:
            label = "source %s" % (node.get("citation"),)
        parts.append('<text x="%d" y="%d" font-size="9" fill="%s">%s</text>'
                     % (x + 8, y + 47, "#a3231b" if node.get("weakest") else "#5b6270",
                        _e(label)))
    parts.append("</svg>")
    return "".join(parts)


def _cite(number: Optional[int]) -> str:
    if not number:
        return ""
    return ' <a class="cite" href="#s%d">[%d]</a>' % (number, number)


def render(ir: Dict[str, Any]) -> str:
    """One HTML file: answer first, a panel per claim, then sources and limits."""
    case = ir.get("case") or {}
    parts: List[str] = []
    add = parts.append
    add("<!doctype html>")
    add('<html lang="en"><head><meta charset="utf-8">')
    add('<meta name="viewport" content="width=device-width, initial-scale=1">')
    add("<title>Proof pack: %s</title>" % _e(case.get("title") or "unnamed case"))
    add("<style>%s</style>" % _STYLE)
    add("</head><body>")

    add("<h1>Proof pack: %s</h1>" % _e(case.get("title") or "unnamed case"))
    add('<p class="muted">Case <code>%s</code>%s%s</p>'
        % (_e(case.get("id") or "unset"),
           " &middot; produced %s" % _e(ir.get("generated_at")) if ir.get("generated_at") else "",
           " &middot; artefact <code>%s</code>" % _e((ir.get("artefact") or {}).get("sha256"))
           if (ir.get("artefact") or {}).get("sha256") else ""))

    add('<div class="answer"><span class="label">The answer</span>%s</div>' % _e(ir.get("answer")))

    for note in case.get("notes") or []:
        add('<p class="note">%s</p>' % _e(note))

    add("<h2>What the words mean</h2>")
    add("<table><tr><th>verdict</th><th>what it rests on</th></tr>")
    for word in proof_pack.VERDICTS:
        add("<tr><td><span class=\"verdict v-%s\">%s</span></td><td>%s</td></tr>"
            % (_e(word), _e(word), _e(proof_pack.MEANING[word])))
    add("</table>")
    add("<p>Every item carries one tag, and a claim is only as strong as the weakest tag "
        "in its critical chain.</p>")
    add("<table><tr><th>tag</th><th>what it is</th></tr>")
    for tag in proof_pack.TAGS:
        add("<tr><td><span class=\"tag\">%s</span></td><td>%s</td></tr>"
            % (_e(tag), _e(proof_pack.TAG_MEANING[tag])))
    add("</table>")

    add('<h2 id="panels">The panels</h2>')
    for index, panel in enumerate(ir.get("panels") or [], start=1):
        add('<section class="panel" id="panel-%s">' % _e(panel.get("id")))
        add("<h3>%d. %s</h3>" % (index, _e(panel.get("statement"))))
        add('<p><span class="verdict v-%s">%s</span> <span class="muted">%s</span></p>'
            % (_e(panel.get("verdict")), _e(panel.get("verdict")),
               _e(panel.get("verdict_meaning"))))
        add("<p>%s</p>" % _e(panel.get("reason")))
        if panel.get("named"):
            add('<p class="muted">Also named in the text above, and cited here: %s.</p>'
                % ", ".join("<strong>%s</strong>%s (%s)"
                            % (_e(item.get("id")), _cite(item.get("citation")),
                               _e(item.get("shows")))
                            for item in panel.get("named")))
        diagram = panel.get("diagram") or {}
        if diagram.get("nodes"):
            marked = any(node.get("weakest") for node in diagram.get("nodes") or [])
            add('<p class="muted">The chain, as %s, %s. Link ids are the pack\'s own and '
                'this claim uses a subset of them, so the sequence has gaps.%s%s'
                % (_e(diagram.get("type")),
                   "drawn from each item's own inputs" if diagram.get("edge_basis") == "inputs"
                   else "in the order the claim depends on them",
                   " The weakest link is the filled node." if marked else "",
                   " A dashed box is a link this panel's text names but its chain does not "
                   "contain." if any(n.get("role") == "named"
                                     for n in diagram.get("nodes") or []) else ""))
            add(_svg(diagram))
        add('<ol class="chain">')
        for step in panel.get("chain") or []:
            add('<li%s><strong>%s</strong> <span class="tag">%s</span>%s<br>%s'
                % (' class="weak"' if step.get("weakest") else "",
                   _e(step.get("id")), _e(step.get("tag")), _cite(step.get("citation")),
                   _e(step.get("shows"))))
            if step.get("problem"):
                add('<br><span class="muted">This link is %s: %s.</span>'
                    % (_e(step.get("tag")), _e(step.get("problem"))))
            add("</li>")
        add("</ol>")
        if panel.get("context"):
            add("<p>Shown beside the claim and not deciding it: %s.</p>"
                % ", ".join("<strong>%s</strong>%s" % (_e(item.get("id")),
                                                       _cite(item.get("citation")))
                            for item in panel.get("context")))
        if panel.get("steps"):
            add("<h3>How to reproduce it</h3><ol>")
            for step in panel.get("steps"):
                add("<li>%s%s</li>" % (_e(step.get("does")),
                                       "".join(_cite(n) for n in step.get("citations") or [])))
            add("</ol>")
        add("<p><strong>What would change this verdict:</strong> %s</p>"
            % _e(panel.get("would_change")))
        for note in panel.get("notes") or []:
            add('<p class="note">%s</p>' % _e(note))
        add("</section>")

    coverage = ir.get("coverage") or {}
    if coverage:
        add("<h2>Coverage: the classes this build can file, and the ones it refuses</h2>")
        add("<p>%s</p>" % _e(_sentence(coverage.get("sentence"))))
        taxonomy = coverage.get("taxonomy") or {}
        add("<table>")
        add("<tr><td>library classes</td><td>%s</td></tr>" % _e(coverage.get("library_classes")))
        add("<tr><td>mapped to an entry</td><td>%s</td></tr>" % _e(coverage.get("mapped")))
        add("<tr><td>needing a variant chosen first</td><td>%s</td></tr>"
            % _e(coverage.get("needs_variant")))
        add("<tr><td>refused, the taxonomy does not describe them</td><td>%s</td></tr>"
            % _e(len(coverage.get("unmapped") or [])))
        add("<tr><td>taxonomy</td><td>%s %s</td></tr>"
            % (_e(taxonomy.get("name")), _e(taxonomy.get("version"))))
        add("<tr><td>mapping read against the taxonomy</td><td>%s</td></tr>"
            % _e(coverage.get("read_at")))
        add("</table>")
        for row in coverage.get("unmapped") or []:
            add('<p class="note"><span class="tag">%s</span> <span class="tag">%s</span> %s</p>'
                % (_e(row.get("class")), _e(row.get("refusal_code")), _e(_sentence(row.get("why")))))

    limits = ir.get("limits") or {}
    add("<h2>What this file does not say</h2>")
    add("<p>%s</p>" % _e(limits.get("proves")))
    add("<p>It does not say %s.</p>" % _e("; ".join(limits.get("not_said") or [])))
    gaps = limits.get("gaps") or []
    if gaps:
        add("<h3>The evidence that is still missing</h3>")
        add("<table><tr><th>what is needed</th><th>why it is missing</th>"
            "<th>whose</th><th>what settles it</th></tr>")
        for gap in gaps:
            add("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                % (_e(gap.get("needs")), _e(gap.get("why_missing")),
                   _e(gap.get("owner")), _e(gap.get("settles"))))
        add("</table>")
    ai = limits.get("ai") or {}
    if ai.get("used"):
        add('<p class="note">%s</p>' % _e(_sentence(ai.get("how"))))

    add('<h2 id="sources">Sources</h2>')
    add("<p>Every number in a panel resolves here. A source carries the tag it earned and "
        "the place it came from; a locator is quoted, and a hash is the file it names.</p>")
    for source in ir.get("sources") or []:
        add('<p id="s%d"><strong>[%d] %s</strong> <span class="tag">%s</span><br>%s%s%s%s</p>'
            % (source.get("n"), source.get("n"), _e(source.get("id")),
               _e(source.get("tag")), _e(source.get("shows")),
               "<br>From: %s" % _e(source.get("source")) if source.get("source") else "",
               "<br>At: <code>%s</code>" % _e(source.get("locator")) if source.get("locator") else "",
               "<br>sha256 <code>%s</code>" % _e(source.get("sha256")) if source.get("sha256") else ""))

    add("<footer>Produced by Curated Arsenal from the files the customer sent. Nothing in "
        "this pack was sent to, installed on, or run against the customer's target. The "
        "file is self-contained: it loads nothing and calls nothing.</footer>")
    add("</body></html>")

    document = "\n".join(parts)
    lowered = document.lower()
    for needle in EXTERNAL:
        if needle in lowered:
            raise ExplainerError("refusing to emit a file that depends on something outside "
                                 "it: %r" % needle)
    return document


def to_html(a_pack: Dict[str, Any]) -> str:
    """The pack as one portable file."""
    return render(explain(a_pack))


def filename(a_pack: Dict[str, Any]) -> str:
    """The name the portable file is written under: the case id, and nothing to escape."""
    case_id = (a_pack.get("case") or {}).get("id") or "proof-pack"
    safe = "".join(char if char.isalnum() or char in "-._" else "-" for char in str(case_id))
    return "proof-pack-%s.html" % safe


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Write the portable file, or check that the one on disk is the one this pack makes."""
    import argparse

    parser = argparse.ArgumentParser(description="Render a proof pack as one portable file.")
    parser.add_argument("--pack", required=True, help="the pack JSON")
    parser.add_argument("--out", help="where to write the HTML; default beside the pack")
    parser.add_argument("--check", action="store_true",
                        help="compare with the file on disk and write nothing")
    args = parser.parse_args(argv)

    with open(args.pack, "r", encoding="utf-8") as handle:
        a_pack = json.load(handle)
    try:
        document = to_html(a_pack)
    except ExplainerError as exc:
        print("explain: %s" % exc)
        return 1
    out = args.out or os.path.join(os.path.dirname(os.path.abspath(args.pack)),
                                   filename(a_pack))
    if args.check:
        try:
            with open(out, "r", encoding="utf-8") as handle:
                on_disk = handle.read()
        except OSError:
            print("explain: %s is missing; run without --check to write it" % out)
            return 1
        if on_disk != document:
            print("explain: %s does not match the pack; run without --check to rewrite it"
                  % out)
            return 1
        print("explain: %s matches the pack" % out)
        return 0
    with open(out, "w", encoding="utf-8") as handle:
        handle.write(document)
    print("explain: wrote %s (%d bytes)" % (out, len(document.encode("utf-8"))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
