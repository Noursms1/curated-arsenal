"""A number in a document is either computed from a file or it is the record of a dated run.

The previous version of this test asked only that prose not state a *new* count: every
sentence that already carried one went into a baseline and was never compared with
anything. The README then said "153 ids in the registry" while `data/tools.json` held 165,
and the panel served 84 live tools, and nothing failed. A baseline that never fails is not
protection, it is a list of exemptions.

So each sentence that states a count now declares which count it states, and the value is
compared with `engine/tally.py`, which computes it from the rows:

    089ff3ffd46e registry_records,live_tools README.md: - 165 ids in the registry ...

Three kinds of declaration, and nothing else is accepted:

- a count name (`registry_records`): compared with today's rows;
- `snapshot:<sha>:<count>`: compared with the rows at that commit, recorded in
  `docs/.counts-snapshots.json` by `python3 scripts/tally.py --snapshot <sha>`. A
  document that records a past measurement names its commit, and the number is checked
  against the rows that produced it;
- `dated:<YYYY-MM-DD>`: a count from a run rather than from the repository (a benchmark,
  a night's cases). The document's header must declare that date, so the sentence cannot
  be read as today's number.

When a number disagrees the test names the file, the sentence, the number it states and
the number the rows give.
"""

import glob
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import wiring_audit  # noqa: E402
import engine.tally as tally_module  # noqa: E402

GENERATED = {"docs/WIRING-AUDIT.md", "docs/PROGRAM-ORDER-COMPETITION.md"}

# A count is a number in front of the noun it counts. Singular forms are here because a
# sentence that says "one tool" and a sentence that says "72 tools" are the same claim.
COUNT_NOUNS = ("tools", "tool", "ids", "id", "scripts", "script", "entries", "entry",
               "questions", "question", "angles", "angle", "rows", "row", "canonical",
               "retired", "modules", "module", "groups", "group")
COUNT_RE = re.compile(r"\b(\d+)\s+(%s)\b" % "|".join(COUNT_NOUNS), re.I)

BASELINE = os.path.join(ROOT, "docs", ".prose-counts-baseline.txt")
HEADER_LINES = 40
BASELINE_CEILING = 32


def _documents():
    """Every file a reader reads as prose: the README, the docs, and the panel."""
    paths = [os.path.join(ROOT, "README.md")]
    paths += sorted(glob.glob(os.path.join(ROOT, "docs", "*.md")))
    paths += sorted(glob.glob(os.path.join(ROOT, "templates", "*.html")))
    paths += sorted(glob.glob(os.path.join(ROOT, "static", "js", "*.js")))
    return [p for p in paths
            if os.path.relpath(p, ROOT).replace(os.sep, "/") not in GENERATED]


def _relative(path):
    return os.path.relpath(path, ROOT).replace(os.sep, "/")


def _prose(path):
    text = open(path, encoding="utf-8").read()
    text = re.sub(r"<!--\s*generated:begin\s*-->.*?<!--\s*generated:end\s*-->", "", text,
                  flags=re.S)
    text = re.sub(r"```.*?```", "", text, flags=re.S)
    return text


def _header(path):
    return "\n".join(open(path, encoding="utf-8").read().split("\n")[:HEADER_LINES])


def _sentence_hash(path, line):
    """Keyed by the sentence, not its line number: inserting a line must not read as new."""
    import hashlib
    return hashlib.sha256(("%s\n%s" % (_relative(path), line.strip())).encode()).hexdigest()[:12]


def violations():
    """One entry per sentence that states a count: hash -> (file, line)."""
    found = {}
    for path in _documents():
        for line in _prose(path).split("\n"):
            if line.lstrip().startswith("|"):
                continue
            if COUNT_RE.search(line):
                found[_sentence_hash(path, line)] = (_relative(path), line.strip())
    return found


def baseline():
    """hash -> (declared counts, sentence), read from the baseline file."""
    entries = {}
    for raw in open(BASELINE, encoding="utf-8"):
        raw = raw.rstrip("\n")
        if not raw.strip() or raw.startswith("#"):
            continue
        key, _, rest = raw.strip().partition(" ")
        declared, _, text = rest.partition(" ")
        entries[key] = (declared.split(","), text)
    return entries


def _computed(key):
    """The number a declaration stands for, or a KeyError saying how to fix it."""
    if key.startswith("snapshot:"):
        _, sha, name = key.split(":", 2)
        return tally_module.snapshot_value(sha, name)
    return tally_module.counts()[key]["value"]


def _is_known(key):
    if key.startswith("dated:"):
        return bool(re.match(r"^\d{4}-\d{2}-\d{2}$", key.split(":", 1)[1]))
    if key.startswith("snapshot:"):
        parts = key.split(":")
        return len(parts) == 3 and parts[2] in tally_module.NAMES
    return key in tally_module.NAMES


def test_the_baseline_declares_what_each_sentence_counts():
    """Every entry names its count, and names one for every number the sentence states."""
    problems = []
    for key, (declared, text) in baseline().items():
        numbers = _stated_numbers(text, len(declared))
        unknown = [d for d in declared if not _is_known(d)]
        if unknown:
            problems.append("%s declares %s, which is not a count this project defines"
                            % (text[:80], ", ".join(unknown)))
        if len(numbers) != len(declared):
            problems.append("%s states %d count(s) %s but declares %d (%s)"
                            % (text[:80], len(numbers), numbers, len(declared),
                               ", ".join(declared)))
    assert not problems, "the baseline does not say what these sentences count:\n" + \
        "\n".join(problems)


def test_no_new_count_in_prose():
    """A new sentence that states a count fails until it declares which count it states."""
    known = baseline()
    current = violations()
    new = sorted("%s %s" % (k, current[k][1][:110]) for k in set(current) - set(known))
    stale = sorted("%s %s" % (k, known[k][1][:110]) for k in set(known) - set(current))
    assert not new, ("prose that states a count without declaring it (add it to "
                     "docs/.prose-counts-baseline.txt with its count, or move the number "
                     "into a generated table):\n" + "\n".join(new))
    assert not stale, ("these no longer state a count - remove them from the baseline:\n"
                       + "\n".join(stale))


def test_every_stated_count_matches_the_rows():
    """The one that matters: a sentence that states a number the rows do not support fails."""
    known = baseline()
    current = violations()
    problems = []
    for key, (declared, text) in known.items():
        path = current.get(key, (None, text))[0]
        numbers = _stated_numbers(text, len(declared))
        for written, declaration in zip(numbers, declared):
            if declaration.startswith("dated:"):
                date = declaration.split(":", 1)[1]
                if path and date not in _header(os.path.join(ROOT, path)):
                    problems.append(
                        "%s states a count from the run dated %s but the document's header "
                        "does not say so: %s" % (path or "?", date, text[:100]))
                continue
            try:
                expected = _computed(declaration)
            except KeyError as exc:
                problems.append("%s: %s" % (text[:100], exc.args[0]))
                continue
            if written != expected:
                problems.append("%s states %s for `%s`; the rows say %d: %s"
                                % (path or "?", written, declaration, expected, text[:100]))
    assert not problems, ("a written number disagrees with the rows it is about:\n"
                          + "\n".join(problems))


def test_the_readme_states_both_registry_counts():
    """A reader must be able to tell 165 from 84 without reading the code."""
    text = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    table = tally_module.counts()
    for name in ("registry_records", "live_tools", "retired_aliases"):
        assert str(table[name]["value"]) in text, (
            "the README does not state `%s` (%d), so the two numbers a reader meets are "
            "not both defined there" % (name, table[name]["value"]))
    assert "docs/NUMBERS.md" in text, "the README does not point at docs/NUMBERS.md"


def test_the_numbers_document_is_current():
    path = os.path.join(ROOT, "docs", "NUMBERS.md")
    before = open(path, encoding="utf-8").read()
    subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "tally.py"), "--write"],
                   check=True, capture_output=True, cwd=ROOT)
    assert open(path, encoding="utf-8").read() == before, (
        "docs/NUMBERS.md is stale; regenerate it with `python3 scripts/tally.py --write`")


def test_the_decompositions_hold():
    broken = [d["arithmetic"] for d in tally_module.decompositions() if not d["holds"]]
    assert not broken, "a count no longer adds up to its parts: %s" % broken


def test_the_tool_matrix_summary_matches_its_own_rows():
    text = open(os.path.join(ROOT, "docs", "TOOL-MATRIX.md")).read()
    counts = {}
    for line in text.split("\n"):
        if not re.match(r"^\| `[^`]+` \|", line):
            continue
        bold = re.findall(r"\*\*([^*]+)\*\*", line)
        status = bold[-1].strip() if bold else "unmeasured"
        counts[status] = counts.get(status, 0) + 1
    summary = text.split("## Counts", 1)[1].split("##", 1)[0]
    for status, n in counts.items():
        assert re.search(r"\| %s \| %d \|" % (re.escape(status), n), summary), (
            "the matrix has %d rows of %s but its Counts table disagrees" % (n, status))
    assert "| **total** | **%d** |" % sum(counts.values()) in summary


def test_the_tool_matrix_lists_only_live_tools():
    tools = json.load(open(os.path.join(ROOT, "data", "tools.json")))["tools"]
    deprecated = {t["id"] for t in tools if t.get("deprecated")}
    text = open(os.path.join(ROOT, "docs", "TOOL-MATRIX.md")).read()
    listed = set(re.findall(r"^\| `([^`]+)` \|", text, re.M))
    assert not (listed & deprecated), "deprecated ids still in the matrix: %s" % (listed & deprecated)
    assert len(listed) == len(wiring_audit.audit()), (
        "the matrix lists %d tools, the registry has %d canonical"
        % (len(listed), len(wiring_audit.audit())))


def test_the_baseline_can_only_shrink():
    """The audit records the baseline length, and it may never exceed the ceiling set here."""
    recorded = re.search(r"prose-counts baseline: (\d+)",
                         open(os.path.join(ROOT, "docs", "WIRING-AUDIT.md")).read())
    assert recorded, "docs/WIRING-AUDIT.md does not record the baseline length"
    n = int(recorded.group(1))
    actual = len([l for l in open(BASELINE) if l.strip() and not l.startswith("#")])
    assert n == actual, "the audit says %d, the baseline holds %d - regenerate the audit" % (n, actual)
    assert n <= BASELINE_CEILING, (
        "the baseline grew to %d, above the ceiling of %d" % (n, BASELINE_CEILING))


def test_the_generated_audit_is_current():
    path = os.path.join(ROOT, "docs", "WIRING-AUDIT.md")
    before = open(path).read()
    subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "wiring_audit.py"), "--write"],
                   check=True, capture_output=True, cwd=ROOT)
    assert open(path).read() == before, "docs/WIRING-AUDIT.md was stale; regenerate it"



# ---------------------------------------------------------------------------
# A count written as a word, and the approximations that are not counts
# ---------------------------------------------------------------------------
#
# `COUNT_RE` reads digits, so a count written as a word escaped it: the README said
# "seventy-odd tools" while the rows held 88, and nothing failed. Two rules close the
# part of that which can be closed without weakening the baseline.
#
# - An approximation is not a count. A number hedged with "-odd", "about", "roughly"
#   and the rest fails whatever it carries, because a number that was computed does
#   not need a hedge. This is the defect the rule was written for: it fails on
#   "seventy-odd" without caring what seventy is, and it would fail on "eighty-odd"
#   while the rows held 88.
# - A number written as a word is read the way a digit is. A sentence the baseline
#   declares is compared with the rows even when it writes "eighty-eight" instead of
#   "88", so the two spellings of one claim get one treatment.
#
# What is not closed, and the measurement behind it: a definite number written as a
# word in a sentence the baseline does not declare is not forced to declare itself.
# A rule that read every written number on a count noun as a total fires on 12 places
# in the documents today, and every one of them is true - "three scripts back two ids
# each", "the two groups the app runs", "two tools keep both halves" - because a
# number in front of a plural noun is as often a subset as a total, and no regex
# tells the two apart. The baseline may only shrink, so it cannot absorb them. The
# forcing step therefore stays on digits, and the cost is named here rather than
# hidden: a new "eighty-five tools" would escape where a new "85 tools" would not.

NUMBER_WORDS = {
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7,
    "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13,
    "fourteen": 14, "fifteen": 15, "sixteen": 16, "seventeen": 17, "eighteen": 18,
    "nineteen": 19, "twenty": 20, "thirty": 30, "forty": 40, "fifty": 50,
    "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90,
}
_UNITS = "one two three four five six seven eight nine".split()
_TEENS = ("ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen "
          "nineteen").split()
_TENS = "twenty thirty forty fifty sixty seventy eighty ninety".split()


def _words(n):
    """A number written the way the documents write it, so a self-test cannot rot."""
    if n < 10:
        return _UNITS[n - 1]
    if n < 20:
        return _TEENS[n - 10]
    if n < 100:
        tens, unit = divmod(n, 10)
        return _TENS[tens - 2] + ("-" + _UNITS[unit - 1] if unit else "")
    return str(n)


def _word_value(text):
    """The number a written quantity stands for, or None when it is not one."""
    total = 0
    for part in re.split(r"[-\s]+", text.strip().lower()):
        if part not in NUMBER_WORDS:
            return None
        total += NUMBER_WORDS[part]
    return total


def _value(token):
    token = token.strip()
    return int(token) if token.isdigit() else _word_value(token)


_WORD_NUMBER = "(?:%s)(?:[-\\s](?:%s))?" % ("|".join(NUMBER_WORDS), "|".join(_UNITS))
_NUMBER_TOKEN = "(?:\\d+|%s)" % _WORD_NUMBER
_NOUNS = "|".join(COUNT_NOUNS)
# The words that make a number a hedge rather than a count. "over" and "under" are
# not here: "169 ids over 166 scripts" is a ratio, not an approximation, and reading it
# as one fired on a true sentence.
_APPROXIMATORS = (r"about|roughly|approximately|around|nearly|almost|"
                  r"more\s+than|fewer\s+than|less\s+than|at\s+least|up\s+to|circa")

# A hedged number on a count noun, or a number with "-odd" attached to one. Both are
# refused outright: neither is a number anyone computed.
APPROXIMATED_RE = re.compile(
    r"\b(?:%s)\s+(?P<aq>%s)\s+(?P<an>%s)\b" % (_APPROXIMATORS, _NUMBER_TOKEN, _NOUNS)
    + r"|\b(?P<oddq>%s)[- ]odd\s+(?P<oddn>%s)\b" % (_NUMBER_TOKEN, _NOUNS),
    re.I,
)

# Every stated count, written either way, in the order it appears in the sentence.
STATED_RE = re.compile(r"\b(\d+|%s)\s+(%s)\b" % (_WORD_NUMBER, _NOUNS), re.I)


def _stated_numbers(text, expected=None):
    """The numbers a sentence states on a count noun, digits and words alike.

    Digits are read first, so a sentence that already declares its counts is compared
    exactly as it was before words were understood. The words are read only when the
    digits do not account for the declarations, which is what lets a sentence write
    "eighty-eight tools" where it used to have to write "88 tools".
    """
    digits = [int(token) for token, _ in COUNT_RE.findall(text)]
    if expected is None or len(digits) == expected:
        return digits
    words = []
    for token, _ in STATED_RE.findall(text):
        number = _value(token)
        if number is not None:
            words.append(number)
    return words if len(words) == expected else digits


def _approximations():
    """(file, sentence) for every hedged or "-odd" number on a count noun."""
    found = []
    for path in _documents():
        for line in _prose(path).split("\n"):
            if line.lstrip().startswith("|"):
                continue
            if APPROXIMATED_RE.search(line):
                found.append((_relative(path), line.strip()))
    return found


def test_an_approximated_count_is_refused():
    """A hedged number is not a count, even when the number under it is right."""
    problems = ["%s: %s" % (path, line[:140]) for path, line in _approximations()]
    assert not problems, (
        "an approximation is not a count: state the number the rows give, or name the "
        "run it came from:\n" + "\n".join(problems))


def _comparison_problems(text, declared):
    """What is wrong with one sentence against the counts it declares, without a file."""
    table = tally_module.counts()
    problems = []
    numbers = _stated_numbers(text, len(declared))
    if len(numbers) != len(declared):
        return ["%s states %d count(s) %s but declares %d (%s)"
                % (text[:80], len(numbers), numbers, len(declared), ", ".join(declared))]
    for written, declaration in zip(numbers, declared):
        if declaration.startswith("dated:"):
            continue
        expected = table[declaration]["value"]
        if written != expected:
            problems.append("%s states %d for `%s`; the rows say %d"
                            % (text[:80], written, declaration, expected))
    return problems


def test_the_word_count_check_catches_a_lie_and_spares_an_honest_form():
    """The check is worth having only if it fires on a lie and stays quiet on truth."""
    live = tally_module.counts()["live_tools"]["value"]
    lie = live + 1

    caught = [
        ("seventy-odd tools", None),
        ("eighty-odd tools", None),
        ("about %d tools" % live, None),
        ("roughly %d tools" % live, None),
        ("%s tools" % _words(lie), ["live_tools"]),
        ("%d tools" % lie, ["live_tools"]),
    ]
    spared = [
        ("%d tools" % live, ["live_tools"]),
        ("%s tools" % _words(live), ["live_tools"]),
        ("dozens of tools", None),
        ("most tools", None),
        ("a handful of tools", None),
        ("three scripts back two ids each", None),
    ]

    def problems(sentence, declared):
        if declared is None:
            return bool(APPROXIMATED_RE.search(sentence))
        return bool(_comparison_problems(sentence, declared))

    missed = [s for s, declared in caught if not problems(s, declared)]
    wrong = [s for s, declared in spared if problems(s, declared)]
    assert not missed, "the check did not fire on: %s" % missed
    assert not wrong, "the check fired on an honest form: %s" % wrong


def test_the_shared_modules_section_names_every_module():
    """A section that names two of five modules is a count the reader cannot check.

    The README states how many shared modules `data/scripts` holds, and its
    shared-modules section named only some of them - so a reader who counted the names
    met two and a reader who read the bullet above met five. Naming each one is the
    fix, and this holds it: add a module and the section has to say so.
    """
    modules = sorted(os.path.basename(path) for path in
                     glob.glob(os.path.join(ROOT, "data", "scripts", "_*.py")))
    counted = tally_module.counts()["shared_modules"]["value"]
    assert len(modules) == counted, (
        "data/scripts holds %d modules, tally counts %d" % (len(modules), counted))
    text = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    assert "### Shared modules in `data/scripts`" in text, (
        "the README no longer has a shared-modules section to check")
    section = text.split("### Shared modules in `data/scripts`", 1)[1].split("\n## ", 1)[0]
    missing = [m for m in modules if m not in section]
    assert not missing, (
        "the shared-modules section does not name %s, and the README says there are %d"
        % (", ".join(missing), len(modules)))
