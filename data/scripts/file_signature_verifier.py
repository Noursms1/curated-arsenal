import sys, json, argparse

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

# Count the traffic this tool sends: the envelope carries requests_sent.
_contract.count_requests()

def load_signatures():
    """قائمة مختصرة من توقيعات الملفات الشائعة (hex) مع اسم النوع."""
    return {
        "25504446": "PDF",
        "89504E47": "PNG",
        "FFD8FF": "JPEG",
        "504B0304": "ZIP",
        "52617221": "RAR",
        "424D": "BMP",
        "7F454C46": "ELF",
        "4D5A": "EXE",
    }

def get_file_type(path, signatures):
    try:
        with open(path, "rb") as f:
            header = f.read(12).hex().upper()
    except Exception as e:
        return {"file": path, "error": str(e)}
    for magic, ftype in signatures.items():
        if header.startswith(magic):
            return {"file": path, "type": ftype, "magic": magic}
    return {"file": path, "type": "unknown"}

# What an extension promises, and what a program will do with the file if the
# bytes win. A document extension over an executable or archive header is how a
# file gets opened by the wrong program.
EXPECTED = {
    ".pdf": "PDF", ".png": "PNG", ".jpg": "JPEG", ".jpeg": "JPEG",
    ".zip": "ZIP", ".rar": "RAR", ".bmp": "BMP",
}
EXECUTABLE_TYPES = ("EXE", "ELF", "ZIP", "RAR")


def main():
    parser = argparse.ArgumentParser(description="تحقق من توقيع الملفات وتحديد نوعها")
    parser.add_argument("files", nargs="*", help="مسارات الملفات للتحليل")
    args = parser.parse_args()

    # إذا لم تُعطَ مسارات عبر سطر الأوامر، اقرأها من stdin سطرًا بسطر
    file_paths = args.files
    if not file_paths:
        file_paths = [line.strip() for line in sys.stdin if line.strip()]

    if not file_paths:
        _contract.emit(_contract.not_checked(
            tool="file_signature_verifier", target=None,
            reason="no file paths were given", check="input"))

    signatures = load_signatures()
    results = [get_file_type(p, signatures) for p in file_paths]

    # The tool identified types and stopped: it never said whether the extension
    # and the bytes agreed, which is the one thing about a file that matters to
    # whoever opened it.
    findings = []
    diagnostics = []
    for item in results:
        if item.get("error"):
            diagnostics.append({"check": "read", "message": "%s: %s"
                                                       % (item.get("file"), item["error"])})
            continue
        path = str(item.get("file") or "")
        ext = os.path.splitext(path)[1].lower()
        detected = item.get("type")
        promised = EXPECTED.get(ext)
        if promised and (not detected or detected == "unknown"):
            # The extension promises a format and the bytes match no known
            # signature at all. That is the same lie as an executable behind a
            # document name, only weaker, and it used to be reported as nothing.
            findings.append(_contract.finding(
                title="%s claims to be a %s but matches no known signature"
                      % (os.path.basename(path), promised),
                severity="low",
                kind="file_type_unrecognised",
                detail="the extension says %s and the first 12 bytes match no signature "
                       "the tool knows" % ext,
                checked="read the first 12 bytes of %s and compared them with the "
                        "signature table" % path,
                evidence_items=[_contract.evidence("file", path, "no signature matched")],
                why_it_matters="A file whose bytes match nothing the reader knows is either "
                               "corrupt or deliberately unlabelled.",
                remediation="Open it with the type the bytes suggest, or treat it as "
                            "untrusted until its origin is known.",
            ))
        if promised and detected and detected != promised and detected in EXECUTABLE_TYPES:
            findings.append(_contract.finding(
                title="%s is %s, not a %s" % (os.path.basename(path), detected, promised),
                severity="high",
                kind="file_type_mismatch",
                detail="the extension says %s and the header says %s" % (ext, detected),
                checked="read the first 12 bytes of %s and compared them with the extension"
                        % path,
                evidence_items=[_contract.evidence(
                    "file", path, "magic %s (%s)" % (item.get("magic") or "?", detected))],
                why_it_matters="A file that lies about its type is opened by the program that "
                               "trusts the name, not the one that would run it.",
                remediation="Treat it as the type the bytes say, and find out where it came "
                            "from.",
            ))

    _contract.emit(_contract.report(
        tool="file_signature_verifier",
        target=", ".join(str(item.get("file")) for item in results[:3]) or None,
        status="completed",
        summary="%d file(s) read, %d with a type that contradicts the extension, "
                "%d unreadable." % (len(results) - len(diagnostics), len(findings),
                                    len(diagnostics)),
        findings=findings,
        results=results,
        diagnostics=diagnostics,
        extra={"version": "1.0.0"},
    ))

if __name__ == "__main__":
    main()
