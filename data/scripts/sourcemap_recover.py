"""Recover a bundle's original sources from the source map it ships, and prove the map is sound.

A site that ships `//# sourceMappingURL=app.js.map` hands over the build's own
record of what the minified file was made of: file names, line numbers, and often
the original text itself. That is the cheapest source-level truth in reverse
engineering, and it is also the easiest place to be lied to, because a stale map
looks exactly like a fresh one until something checks it.

This tool checks the map against itself before it reports anything:

  * the mappings are decoded and re-encoded, and the result must be the exact
    string the map carried - a decoder that drops or shifts a segment fails here;
  * every mapping must land inside the source it names - a map that points past
    the end of its own source is stale, and stale is refused, not reported;
  * generated lines with no mapping are counted, because the recovered sources
    are a floor: the code on those lines is in the bundle and not in the map.

It never fetches anything. If the map is not on disk and `sourcesContent` is
absent, that is `sources_absent`, not a reason to go and get it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys

B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
SOURCE_MAP_REF = re.compile(r"[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)")

REFUSAL_CLASSES = (
    "not_a_local_file",
    "no_source_map",
    "map_unreadable",
    "map_inconsistent",
    "sources_absent",
)


def decode_vlq(segment):
    """One base64-VLQ segment as a list of signed integers."""
    values, shift, value = [], 0, 0
    for char in segment:
        digit = B64.index(char) if char in B64 else None
        if digit is None:
            raise ValueError("character %r is not base64-VLQ" % char)
        cont = digit & 32
        digit &= 31
        value += digit << shift
        if cont:
            shift += 5
        else:
            negative = value & 1
            value >>= 1
            values.append(-value if negative else value)
            shift, value = 0, 0
    if shift:
        raise ValueError("segment ends mid-value")
    return values


def encode_vlq(values):
    out = []
    for number in values:
        value = (-number << 1) | 1 if number < 0 else number << 1
        chunk = value & 31
        value >>= 5
        while value:
            out.append(B64[chunk | 32])
            chunk = value & 31
            value >>= 5
        out.append(B64[chunk])
    return "".join(out)


def decode_mappings(mappings):
    """Absolute (generated_line, column, source, source_line, source_column) tuples."""
    lines, segments = [], []
    generated_line = 0
    source = source_line = source_column = 0
    for group in mappings.split(";"):
        column = 0
        line_segments = []
        if group:
            for raw in group.split(","):
                if not raw:
                    continue
                fields = decode_vlq(raw)
                column += fields[0]
                if len(fields) >= 4:
                    source += fields[1]
                    source_line += fields[2]
                    source_column += fields[3]
                    line_segments.append((generated_line, column, source, source_line, source_column))
                else:
                    line_segments.append((generated_line, column, None, None, None))
        lines.append(line_segments)
        segments.extend(line_segments)
        generated_line += 1
    return lines, segments


def encode_mappings(lines):
    """The inverse of `decode_mappings`, for the round-trip check."""
    out = []
    source = source_line = source_column = 0
    for line_segments in lines:
        column = 0
        parts = []
        for (generated_line, col, src, src_line, src_col) in line_segments:
            fields = [col - column]
            column = col
            if src is not None:
                fields += [src - source, src_line - source_line, src_col - source_column]
                source, source_line, source_column = src, src_line, src_col
            parts.append(encode_vlq(fields))
        out.append(",".join(parts))
    return ";".join(out)


def _refuse(kind, detail, extra=None):
    document = {"tool": "sourcemap_recover", "status": "refused",
                "refusal": {"class": kind, "detail": detail}}
    if extra:
        document.update(extra)
    print(json.dumps(document, indent=1))
    return 2


def analyse(bundle_text, payload):
    """Validate the map, then reconstruct each source. Returns a report or a refusal."""
    if payload.get("version") != 3:
        return {"refusal": ("map_inconsistent", "the map says version %r; only version 3 mappings are read"
                            % payload.get("version"))}
    mappings = payload.get("mappings")
    if not isinstance(mappings, str) or not mappings:
        return {"refusal": ("map_inconsistent", "the map carries no mappings string")}
    try:
        lines, segments = decode_mappings(mappings)
    except ValueError as exc:
        return {"refusal": ("map_inconsistent", "the mappings could not be decoded: %s" % exc)}

    reencoded = encode_mappings(lines)
    if reencoded != mappings:
        return {"refusal": ("map_inconsistent",
                            "decoding and re-encoding the mappings did not reproduce them, so this decoder "
                            "cannot be trusted to have read them correctly"),
                "round_trip": {"original": mappings[:120], "reencoded": reencoded[:120]}}

    sources = payload.get("sources") or []
    contents = payload.get("sourcesContent") or []
    if not contents:
        return {"refusal": ("sources_absent",
                            "the map names its sources but carries no sourcesContent, and this tool does not "
                            "fetch: the original text is not in the file it was given")}
    if len(contents) != len(sources):
        return {"refusal": ("map_inconsistent",
                            "the map names %d sources and carries %d contents" % (len(sources), len(contents)))}

    # Every mapping must land inside the source it names. A map that points past
    # the end of its own source was written against a different version of it.
    beyond = []
    for (generated_line, column, source, source_line, source_column) in segments:
        if source is None:
            continue
        if source >= len(sources) or source_line is None:
            beyond.append({"generated_line": generated_line + 1, "source": source})
            continue
        source_lines = contents[source].split("\n")
        if source_line >= len(source_lines):
            beyond.append({"generated_line": generated_line + 1, "source": sources[source],
                           "source_line": source_line + 1, "source_lines": len(source_lines)})
    if beyond:
        return {"refusal": ("map_inconsistent",
                            "%d mapping(s) point past the end of the source they name, so this map was written "
                            "against a different version of the source" % len(beyond)),
                "beyond": beyond[:10]}

    recovered, per_source = [], {}
    for (generated_line, column, source, source_line, source_column) in segments:
        if source is None:
            continue
        per_source.setdefault(source, set()).add(generated_line)
    for index, name in enumerate(sources):
        text = contents[index]
        recovered.append({
            "source": name,
            "sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(),
            "bytes": len(text),
            "lines": len(text.split("\n")),
            "generated_lines_mapped": len(per_source.get(index, set())),
            "content": text,
        })

    # Count lines that carry code: a trailing newline and the sourceMappingURL
    # comment are not code the map is expected to describe.
    bundle_lines = bundle_text.split("\n")
    generated_lines = sum(1 for line in bundle_lines if line.strip())
    mapped_lines = sum(1 for index, line in enumerate(lines)
                       if line and index < len(bundle_lines) and bundle_lines[index].strip())
    return {
        "round_trip": {"checked": True, "identical": True, "segments": len(segments)},
        "recovered": recovered,
        "counts": {
            "sources": len(sources),
            "segments": len(segments),
            "generated_lines": generated_lines,
            "generated_lines_mapped": mapped_lines,
            "generated_lines_unmapped": generated_lines - mapped_lines,
        },
        "unrecovered": (None if mapped_lines == generated_lines else
                        "%d generated line(s) map nowhere; the recovered sources are a floor, not the whole "
                        "bundle" % (generated_lines - mapped_lines)),
    }


def _safe_name(source):
    name = source.replace("\\", "/").lstrip("/")
    parts = [part for part in name.split("/") if part not in ("", ".", "..")]
    return os.path.join(*parts) if parts else "source"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bundle", required=True, help="local file holding the generated bundle")
    parser.add_argument("--map", help="local file holding the source map; default: the one the bundle names")
    parser.add_argument("--out", help="directory to write the recovered sources into")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    for label, path in (("bundle", args.bundle), ("map", args.map)):
        if path and re.match(r"^[a-z]+://", path, re.I):
            return _refuse("not_a_local_file", "%r is a remote target; this tool reads files on disk" % path)
    if not os.path.isfile(args.bundle):
        return _refuse("not_a_local_file", "%r is not a file this tool can read" % args.bundle)
    bundle_text = open(args.bundle, "r", encoding="utf-8", errors="replace").read()

    map_path = args.map
    if not map_path:
        match = SOURCE_MAP_REF.search(bundle_text)
        if not match:
            return _refuse("no_source_map", "the bundle names no sourceMappingURL and no --map was given; "
                                            "nothing was read")
        candidate = os.path.join(os.path.dirname(os.path.abspath(args.bundle)), match.group(1))
        if not os.path.isfile(candidate):
            return _refuse("no_source_map",
                           "the bundle names %r and that file is not on disk; fetching it is a request the "
                           "program's rules have to govern, so it is not done here" % match.group(1))
        map_path = candidate
    if not os.path.isfile(map_path):
        return _refuse("not_a_local_file", "%r is not a file this tool can read" % map_path)

    try:
        payload = json.loads(open(map_path, "r", encoding="utf-8", errors="replace").read())
    except ValueError as exc:
        return _refuse("map_unreadable", "the map is not JSON: %s" % exc)
    if not isinstance(payload, dict):
        return _refuse("map_unreadable", "the map is not a JSON object")

    report = analyse(bundle_text, payload)
    if "refusal" in report:
        return _refuse(*report["refusal"], extra={k: v for k, v in report.items() if k != "refusal"})

    document = {
        "tool": "sourcemap_recover",
        "status": "completed",
        "bundle": args.bundle,
        "map": map_path,
        "bundle_sha256": hashlib.sha256(bundle_text.encode("utf-8", "replace")).hexdigest(),
        "map_sha256": hashlib.sha256(open(map_path, "rb").read()).hexdigest(),
        "round_trip": report["round_trip"],
        "counts": report["counts"],
        "recovered": report["recovered"],
        "unrecovered": report["unrecovered"],
        "method": ("VLQ decode, re-encode and compare; every mapping checked against the length of the source "
                   "it names; sources taken from sourcesContent, never fetched"),
    }

    if args.out:
        written = []
        for item in document["recovered"]:
            target = os.path.join(args.out, _safe_name(item["source"]))
            os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
            with open(target, "w", encoding="utf-8") as handle:
                handle.write(item["content"])
            digest = hashlib.sha256(open(target, "rb").read()).hexdigest()
            written.append({"source": item["source"], "path": target, "sha256": digest,
                            "matches_map": digest == item["sha256"]})
        document["written"] = written

    if args.json:
        print(json.dumps(document, indent=1))
        return 0

    counts = document["counts"]
    print("bundle: %s, map: %s" % (args.bundle, map_path))
    print("mappings: %d segments, round-trip identical: %s"
          % (counts["segments"], document["round_trip"]["identical"]))
    print("sources recovered: %d of %d; generated lines mapped %d of %d"
          % (len(document["recovered"]), counts["sources"],
             counts["generated_lines_mapped"], counts["generated_lines"]))
    for item in document["recovered"]:
        print("  %-24s %5d bytes  %s" % (item["source"], item["bytes"], item["sha256"][:16]))
    if document.get("written"):
        print("written: %d file(s) under %s" % (len(document["written"]), args.out))
    if document["unrecovered"]:
        print("unrecovered: %s" % document["unrecovered"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
