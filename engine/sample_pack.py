# -*- coding: utf-8 -*-
"""The sample pack page, rendered from the pack file at request time.

A committed HTML snapshot of the pack is the same class of defect as a tool that reports a
clean target without checking: the page would be a claim about the pack that is not the pack.
It keeps the old words after the pack changes, and nothing fails. So the page renders the
pack file that is on this branch, on every request, and says which pack it is showing and
when that pack was produced, so a reader can tell a stale file from a current one.

Two refusals, because a sample page that renders nothing is worse than one that says why:

* a pack file that is missing or unreadable renders the "sample is unavailable" state rather
  than an empty page or a 500;
* a pack file that does not name its case and its production time is treated as malformed,
  for the same reason - a page that cannot say which pack it shows must not pretend to.

The rendering is `markdown` with tables, and one presentational move: the pack's verdict table
is put before its definitions. A prospect wants the three answers first; the definitions are
reference.
"""
from __future__ import annotations

import os
import re
from typing import Any, Dict, Optional

PACK_ENV = "ARSENAL_SAMPLE_PACK"
DEFAULT_PACK = os.path.join("cases", "proof-pack-sample", "out", "proof-pack.md")

# A pack is a document, not a dataset. A file larger than this is not one of ours.
MAX_BYTES = 512 * 1024

# The two headings the presentational move depends on, by the words the pack uses.
VERDICTS_HEADING = "the verdicts"
WORDS_HEADING = "what the words mean"

_TITLE_RE = re.compile(r"^#\s+(.+)$", re.M)
_CASE_RE = re.compile(r"Case `([^`]+)`")
_PRODUCED_RE = re.compile(r"Produced (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)")


class SamplePackError(Exception):
    """A pack that cannot be shown, with the sentence the page prints."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def pack_path(base_dir: Optional[str] = None, env: Optional[Dict[str, str]] = None) -> str:
    """Where this deployment's pack file is. A deployment may point it elsewhere."""
    source = os.environ if env is None else env
    configured = (source.get(PACK_ENV) or "").strip()
    if configured:
        return configured if os.path.isabs(configured) else os.path.join(base_dir or ".", configured)
    return os.path.join(base_dir or ".", DEFAULT_PACK)


def read(path: str) -> str:
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise SamplePackError("sample_missing", "The sample pack file is not on this branch: %s"
                              % exc.strerror)
    if size > MAX_BYTES:
        raise SamplePackError("sample_too_large", "The file at %s is not a pack: it is larger "
                                                  "than a pack can be." % path)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise SamplePackError("sample_unreadable", "The sample pack file could not be read: %s"
                              % exc)


def metadata(markdown_text: str) -> Dict[str, str]:
    """The case, the title and the production time the pack states about itself.

    All three are required. A file that does not carry them is not a pack this page can
    show, and it is refused rather than rendered as though it were.
    """
    title = _TITLE_RE.search(markdown_text)
    case = _CASE_RE.search(markdown_text)
    produced = _PRODUCED_RE.search(markdown_text)
    missing = [name for name, match in (("title", title), ("case", case), ("production time",
                                                                         produced)) if not match]
    if missing:
        raise SamplePackError(
            "sample_malformed",
            "The file at the sample path is not a pack this page can show: it does not state "
            "its %s." % ", ".join(missing),
        )
    return {"title": title.group(1).strip(), "case_id": case.group(1).strip(),
            "produced_at": produced.group(1)}


def _heading(section: str) -> str:
    match = re.match(r"<h2>(.*?)</h2>", section)
    return (match.group(1) if match else "").strip().lower()


def verdicts_first(html: str) -> str:
    """Put the pack's verdict table before its definitions, and change nothing else.

    Section order is the only thing moved: every section keeps its own words. A pack that
    has no verdict section, or no definitions section, is rendered as it is.
    """
    parts = re.split(r"(?=<h2>)", html)
    if len(parts) < 3:
        return html
    head, sections = parts[0], parts[1:]
    verdicts = next((index for index, section in enumerate(sections)
                     if _heading(section) == VERDICTS_HEADING), None)
    words = next((index for index, section in enumerate(sections)
                  if _heading(section) == WORDS_HEADING), None)
    if verdicts is None or words is None or verdicts < words:
        return html
    block = sections.pop(verdicts)
    sections.insert(words, block)
    return head + "".join(sections)


def _cards(rows) -> str:
    """The narrow rendering of the verdict table: one card per row, in the table's order."""
    import html as html_module

    def escape(value: str) -> str:
        return html_module.escape(str(value or ""), quote=True)

    parts = ['<div class="verdict-cards">']
    for row in rows:
        parts.append('<div class="verdict-card">')
        parts.append('<p class="verdict-claim">%s</p>' % escape(row["claim"]))
        parts.append('<p class="verdict-answer"><code>%s</code></p>' % escape(row["verdict"]))
        if row.get("weakest_link"):
            parts.append('<p class="verdict-link">weakest link: <code>%s</code></p>'
                         % escape(row["weakest_link"]))
        parts.append("</div>")
    parts.append("</div>")
    return "".join(parts)


SCROLL_HINT = "Tables wider than the screen scroll sideways."


def extract_verdicts(html: str):
    """The verdict table's own rows, and the table wrapped so a narrow screen can hide it.

    The cards a phone shows are built from this table rather than from a second copy of the
    claims, so the two renderings cannot disagree: if the table says something else
    tomorrow, the cards say it too. A page whose narrow layout told a different story from
    its wide one would be a second document pretending to be the first.
    """
    from bs4 import BeautifulSoup

    soup = BeautifulSoup(html, "html.parser")
    heading = next((tag for tag in soup.find_all("h2")
                    if tag.get_text(strip=True).lower() == VERDICTS_HEADING), None)
    if heading is None:
        return [], html
    table = heading.find_next("table")
    if table is None:
        return [], html
    headers = [cell.get_text(" ", strip=True).lower() for cell in table.find_all("th")]
    if "claim" not in headers or "verdict" not in headers:
        return [], html
    rows = []
    for row in table.find_all("tr"):
        cells = row.find_all("td")
        if not cells:
            continue
        record = dict(zip(headers, [cell.get_text(" ", strip=True) for cell in cells]))
        if record.get("claim") and record.get("verdict"):
            rows.append({"number": record.get("#", ""), "claim": record["claim"],
                         "verdict": record["verdict"],
                         "weakest_link": record.get("weakest link", "")})
    if not rows:
        return [], html
    wrapper = soup.new_tag("div")
    wrapper["class"] = "verdict-table"
    table.wrap(wrapper)

    # Every table in the pack, not only this one, sits in a box that scrolls: a table whose
    # content is wider than the column it is in makes the whole page scroll sideways, and a
    # reader who has to drag the page to read a row has lost the document. The box contains
    # the overflow; nothing is hidden and nothing is cut off.
    for each in soup.find_all("table"):
        if each.parent is not None and "table-scroll" in (each.parent.get("class") or []):
            continue
        box = soup.new_tag("div")
        box["class"] = "table-scroll"
        each.wrap(box)

    # The cards are the narrow rendering of this table, so they go where the table is: under
    # the section heading the pack already has, in document order. A phone reader meets the
    # verdicts after the pack has said what it is, not before the title.
    cards = BeautifulSoup(_cards(rows), "html.parser")
    anchor = wrapper
    for node in list(cards.children):
        anchor.insert_after(node)
        anchor = node

    # The scroll notice belongs with the first table that actually scrolls on a narrow
    # screen, which is the definitions table below this section, not the top of the page and
    # not inside the verdict block a narrow screen hides.
    following = [table for table in soup.find_all("table")
                 if table is not wrapper and wrapper not in table.parents]
    if following:
        note = soup.new_tag("p")
        note["class"] = "sample-scroll-hint"
        note.string = SCROLL_HINT
        following[0].insert_after(note)
    return rows, str(soup)


def render(markdown_text: str) -> str:
    import markdown  # imported here so a deployment without it still boots the rest

    return verdicts_first(markdown.markdown(markdown_text, extensions=["tables", "sane_lists"]))


def display_path(path: str, base_dir: Optional[str] = None) -> str:
    """The path a reader is shown: the repository's own, not this machine's."""
    if base_dir:
        try:
            relative = os.path.relpath(path, os.path.abspath(base_dir))
        except ValueError:
            return path
        if not relative.startswith(".."):
            return relative.replace(os.sep, "/")
    return path


def page(base_dir: Optional[str] = None, env: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """What the page renders: the pack, or the reason it cannot be shown."""
    path = pack_path(base_dir, env)
    shown = display_path(path, base_dir)
    try:
        text = read(path)
        facts = metadata(text)
        verdicts, html = extract_verdicts(render(text))
    except SamplePackError as refused:
        return {"available": False, "path": path, "display_path": shown,
                "error": refused.message, "code": refused.code, "html": "", "title": "",
                "case_id": "", "produced_at": "", "verdicts": []}
    facts.update({"available": True, "path": path, "display_path": shown, "html": html,
                  "error": "", "code": "", "verdicts": verdicts})
    return facts
