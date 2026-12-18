import sys, re, json

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402
URL_RE = re.compile(r"https?://[^\s\"'<>\x00-\x1f]{5,200}")
def extract(path):
    """Every URL in a file, capped, as a report rather than a bare object."""
    try:
        with open(path, "rb") as f:
            data = f.read(10 * 1024 * 1024).decode("utf-8", errors="ignore")
    except Exception as e:
        return _contract.not_checked(
            tool="url_extractor", target=path,
            reason="the file could not be read: %s" % e, check="read")
    urls = sorted(set(URL_RE.findall(data)))
    shown, note = _contract.cap_list(urls, 100)
    return _contract.report(
        tool="url_extractor",
        target=path,
        status="completed",
        summary="%s: %d unique URL(s)%s." % (path, len(urls),
                                             ((" (" + note + ")") if note else "")),
        findings=[],
        results={"file": path, "count": len(urls), "urls": shown, "note": note},
        diagnostics=[],
        extra={"version": "1.0.0"},
    )


if __name__ == "__main__":
    # input() printed a "Path: " prompt ahead of the JSON and blocked with no stdin.
    p = sys.argv[1] if len(sys.argv) > 1 else sys.stdin.read().strip()
    if not p:
        _contract.emit(_contract.not_checked(
            tool="url_extractor", target=None, reason="no path was given", check="input"))
    _contract.emit(extract(p))
