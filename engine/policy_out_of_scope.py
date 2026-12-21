"""Read a policy's out-of-scope section line by line, and account for every line.

The hole this closes: a guard that reads the snapshot with the same eye that built the
profile cannot see a line neither of them understood. Here every non-empty line comes back
classified as one of heading, framing, class or continuation - and a line that fits none of
those comes back `unclassified`, which is a failure rather than a silence.

Each row carries the section it came from and what it applies to, because a class that
excludes an Android behaviour is not a filter on a web tool, and the reverse filters
nothing.
"""

from __future__ import annotations

from typing import Dict, List

SECTION = "Out-of-Scope Vulnerabilities"

HEADINGS = {
    SECTION: "web",
    "Out of Scope bugs for Android apps": "android",
    "Out of Scope bugs for iOS apps": "ios",
}

FRAMING = (
    "This section contains issues that are not accepted under this program, because they are malicious and/or because they have a low-security impact and will be immediately marked as invalid.",
    "The following findings are specifically excluded from the bounty:",
)

# The panel's closing lines and its own trailing note. They are accounted for by name
# rather than guessed at: a line that is not one of these and is not a heading, a class,
# a continuation or framing still comes back unclassified, which fails the build.
SIGNOFF = (
    "We are looking forward to seeing your reports,",
    "Happy hunting !",
    "\U0001f697 Grab Application Security Team \U0001f697",
)

END_MARKER = "<!-- policy text ends -->"

# The panel's closing note, matched by its opening words because the sentence runs on.
SIGNOFF_PREFIX = "Please note that the rules, rewards, and assets in this Policy Page"


def section_text(policy: str) -> str:
    marker = "\n%s\n" % SECTION
    if marker not in policy:
        raise ValueError("the snapshot has no %r heading" % SECTION)
    return policy[policy.index(marker) + 1:]


def classify(policy: str) -> Dict[str, List[Dict[str, str]]]:
    """Every line in the section, classified. Nothing is dropped."""
    rows: List[Dict[str, str]] = []
    problems: List[str] = []
    section = SECTION
    applies_to = HEADINGS[SECTION]
    parent = None

    past_the_end = False
    for raw in section_text(policy).split("\n"):
        line = raw.strip()
        if not line:
            continue
        if past_the_end:
            rows.append({"kind": "outside_policy", "text": line, "section": section, "applies_to": applies_to})
            continue
        if line == END_MARKER:
            past_the_end = True
            rows.append({"kind": "outside_policy", "text": line, "section": section, "applies_to": applies_to})
            continue
        if line.startswith(SIGNOFF_PREFIX) or line in SIGNOFF:
            rows.append({"kind": "signoff", "text": line, "section": section, "applies_to": applies_to})
            continue
        if line in HEADINGS:
            section = line
            applies_to = HEADINGS[line]
            parent = None
            rows.append({"kind": "heading", "text": line, "section": section, "applies_to": applies_to})
            continue
        if line in FRAMING:
            rows.append({"kind": "framing", "text": line, "section": section, "applies_to": applies_to})
            continue
        if line.startswith(("- ", "\u2022 ")):
            # A bullet inside the section is an exclusion, never decoration: the only
            # bullets that are not are the ones past the end marker, caught above.
            row = {"kind": "class", "role": "child" if parent else "standalone", "text": line,
                   "section": section, "applies_to": applies_to}
            if parent:
                row["parent"] = parent
            rows.append(row)
            continue
        if line.endswith(":") and len(line.split()) <= 8:
            parent = line
            rows.append({"kind": "class", "role": "parent", "text": line, "section": section,
                         "applies_to": applies_to})
            continue
        if line[0].isupper() and line.rstrip(".") == line.rstrip(".").strip():
            row = {"kind": "class", "role": "child" if parent else "standalone", "text": line,
                   "section": section, "applies_to": applies_to}
            if parent:
                row["parent"] = parent
            rows.append(row)
            continue
        if line[0].islower():
            rows.append({"kind": "continuation", "text": line, "section": section,
                         "applies_to": applies_to, "continues": parent})
            continue
        problems.append("a line in the section fits no category: %r" % line[:140])
        rows.append({"kind": "unclassified", "text": line, "section": section, "applies_to": applies_to})

    return {"rows": rows, "problems": problems}


def classes(parsed: Dict[str, List[Dict[str, str]]]) -> List[Dict[str, str]]:
    return [row for row in parsed["rows"] if row["kind"] == "class"]
