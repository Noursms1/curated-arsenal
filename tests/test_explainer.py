"""The portable pack file, and the four keys it is built on.

Every test here is about the file a reader opens: that the answer comes first, that
a connection without a citation cannot exist, that the weakest link is drawn rather
than described, and that the file depends on nothing outside itself. The verdicts
inside it are `engine/proof_pack.py`'s, not this module's, so the tests use a real
pack for the verdicts and construct packs only for the shapes this module decides.
"""

import json
import os
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import explainer, proof_pack  # noqa: E402

SAMPLE = os.path.join(ROOT, "cases", "proof-pack-sample", "out", "proof-pack.json")


def _sample():
    with open(SAMPLE, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _coverage():
    """A coverage block that satisfies the pack's own arithmetic."""
    return {
        "library_classes": 2, "mapped": 2, "needs_variant": 0,
        "read_at": "2026-12-27T00:00:00Z", "refusal_code": "vrt_class_unmapped",
        "sentence": "2 of the library's 2 classes map to an entry.",
        "taxonomy": {"name": "T", "version": "1.0", "release_date": "2026-01-01",
                     "sha256": "0" * 64},
        "unmapped": [],
    }


def _built(claims, links, gaps=None):
    return proof_pack.pack(
        case={"id": "test-case/1", "title": "a case for the explainer"},
        artefact={"name": "a.apk", "sha256": "a" * 64},
        policy={}, claims=claims, links=links, runs=[], coverage=_coverage(),
        gaps=gaps, generated_at="2026-12-27T00:00:00Z")


def _strong_link(link_id="L1", **extra):
    return proof_pack.link(id=link_id, kind="a reading", tag=proof_pack.RECOMPUTED,
                           shows="the manifest says what it says", source="the APK",
                           **extra)


def test_the_contract_has_its_four_keys_and_the_file_follows_them():
    ir = explainer.explain(_sample())
    for key in explainer.CONTRACT:
        assert key in ir, key
    document = explainer.to_html(_sample())
    assert document.index('class="answer"') < document.index('id="panels"')
    assert document.index('id="panels"') < document.index('id="sources"')


def test_every_connection_carries_a_citation_that_resolves_to_a_source():
    ir = explainer.explain(_sample())
    numbers = {source["n"] for source in ir["sources"]}
    for panel in ir["panels"]:
        for step in panel["chain"]:
            assert step["citation"] in numbers, (panel["id"], step["id"])
        for item in panel["context"]:
            assert item["citation"] in numbers, (panel["id"], item["id"])
        for step in panel["steps"]:
            for number in step["citations"]:
                assert number in numbers
    document = explainer.to_html(_sample())
    for number in numbers:
        assert 'href="#s%d"' % number in document


def test_every_source_is_cited_by_something():
    ir = explainer.explain(_sample())
    cited = set()
    for panel in ir["panels"]:
        cited |= {step["citation"] for step in panel["chain"]}
        cited |= {item["citation"] for item in panel["context"]}
        for step in panel["steps"]:
            cited |= set(step["citations"])
    assert cited == {source["n"] for source in ir["sources"]}


def test_the_weakest_link_is_a_node_and_is_marked():
    ir = explainer.explain(_sample())
    for panel in ir["panels"]:
        marked = [node["id"] for node in panel["diagram"]["nodes"] if node["weakest"]]
        carriers = [node["id"] for node in panel["diagram"]["nodes"]
                    if node["tag"] == panel["weakest"]]
        if panel["verdict"] == proof_pack.SUPPORTED:
            assert marked == [], panel["id"]
        else:
            assert marked == carriers, panel["id"]
            assert marked, panel["id"]
    document = explainer.to_html(_sample())
    assert "<svg" in document
    assert "weakest link" in document


def test_a_caller_claim_is_drawn_as_a_sequence():
    caller = [panel for panel in explainer.explain(_sample())["panels"]
              if panel["requires"] == "unrelated_caller"]
    assert caller, "the sample carries a caller claim"
    assert caller[0]["diagram"]["type"] == "sequence"


def test_a_derivation_is_drawn_as_dataflow_with_input_edges():
    links = [
        _strong_link("L1"),
        proof_pack.link(id="L2", kind="a derivation", tag=proof_pack.DERIVED,
                        shows="the total, computed", source=None, inputs=["L1"]),
    ]
    claims = [proof_pack.claim(id="C-1", statement="the total holds", chain=["L1", "L2"],
                               would_change="a second reading of the same field")]
    ir = explainer.explain(_built(claims, links))
    diagram = ir["panels"][0]["diagram"]
    assert diagram["type"] == "dataflow"
    assert diagram["edge_basis"] == "inputs"
    assert ["L1", "L2"] in diagram["edges"]
    assert ir["diagram_type"] == "dataflow"


def test_the_file_loads_nothing_outside_itself():
    document = explainer.to_html(_sample()).lower()
    for needle in explainer.EXTERNAL:
        assert needle not in document, needle
    assert "<script" not in document
    assert document.count("<style>") == 1


def test_a_pack_the_pack_module_refuses_is_not_explained():
    a_pack = _sample()
    a_pack["findings"][0]["verdict"] = proof_pack.SUPPORTED
    with pytest.raises(explainer.ExplainerError) as refused:
        explainer.explain(a_pack)
    assert "supported_on_weak_link" in str(refused.value) or \
           "verdict_not_computed" in str(refused.value)


def test_a_supported_pack_says_so_and_keeps_every_tag():
    claims = [proof_pack.claim(id="C-1", statement="the component is exported",
                               chain=["L1"], would_change="a second reading of the manifest")]
    ir = explainer.explain(_built(claims, [_strong_link()]))
    assert ir["panels"][0]["verdict"] == proof_pack.SUPPORTED
    assert ir["answer"].startswith("All 1 claim")
    document = explainer.to_html(_built(claims, [_strong_link()]))
    assert proof_pack.RECOMPUTED in document
    section = document.split('id="panels"')[1].split("</section>")[0]
    assert "weakest link" not in section


def test_a_pack_that_supports_nothing_says_none_rather_than_one():
    ir = explainer.explain(_sample())
    assert ir["answer"].startswith("This pack supports none of its 3 claims")


def test_every_link_id_the_prose_names_is_findable():
    """A reader who follows an id out of the text has to land somewhere.

    The pack's ids are one pool, so a claim's chain has gaps, and a reason can name a
    link the chain does not contain. Either it is in the chain, in the context beside
    it, or in the named list with a citation of its own.
    """
    ir = explainer.explain(_sample())
    numbers = {source["n"] for source in ir["sources"]}
    for panel in ir["panels"]:
        in_chain = {step["id"] for step in panel["chain"]}
        in_context = {item["id"] for item in panel["context"]}
        named = {item["id"]: item for item in panel["named"]}
        for item in named.values():
            assert item["citation"] in numbers
        text = " ".join([panel["statement"], panel["reason"], panel["would_change"]]
                        + panel["notes"] + [step["does"] for step in panel["steps"]])
        for link_id in set(re.findall(r"\bL\d+\b", text)):
            assert link_id in in_chain or link_id in in_context or link_id in named, \
                (panel["id"], link_id)
        drawn = {node["id"] for node in panel["diagram"]["nodes"]}
        for link_id in in_chain | set(named):
            assert link_id in drawn, (panel["id"], link_id)


def test_a_link_named_but_not_in_the_chain_is_drawn_dashed_and_cited():
    ir = explainer.explain(_sample())
    panel = next(p for p in ir["panels"] if p["id"] == "C-2")
    named = {item["id"] for item in panel["named"]}
    assert "L3" in named, "the sample's reason names L3"
    off_chain = [node for node in panel["diagram"]["nodes"] if node.get("role") == "named"]
    assert [node["id"] for node in off_chain] == ["L3"]
    assert off_chain[0]["citation"]
    document = explainer.to_html(_sample())
    assert 'stroke-dasharray="5 3"' in document
    assert "named in the text" in document


def test_the_page_says_the_link_ids_have_gaps():
    document = explainer.to_html(_sample())
    assert "this claim uses a subset of them, so the sequence has gaps" in document


def test_coverage_gaps_and_limits_are_in_the_file():
    a_pack = _sample()
    ir = explainer.explain(a_pack)
    assert ir["coverage"]["sentence"]
    document = explainer.to_html(a_pack)
    assert "Coverage: the classes this build can file" in document
    for gap in ir["limits"]["gaps"]:
        assert explainer._e(gap["needs"]) in document
    assert "What this file does not say" in document
    for line in proof_pack.NOT_SAID:
        assert explainer._e(line) in document


def test_the_name_is_the_case_id_and_escapes_nothing():
    assert explainer.filename({"case": {"id": "pp-northwind-tickets-4-2-1"}}) == \
        "proof-pack-pp-northwind-tickets-4-2-1.html"
    assert "/" not in explainer.filename({"case": {"id": "test-case/1"}})
    assert explainer.filename({}) == "proof-pack-proof-pack.html"


def test_check_mode_writes_nothing_and_refuses_a_stale_file(tmp_path):
    out = tmp_path / "pack.html"
    argv = ["--pack", SAMPLE, "--out", str(out)]
    assert explainer.main(argv + ["--check"]) == 1
    assert not out.exists()
    assert explainer.main(argv) == 0
    assert out.exists()
    assert explainer.main(argv + ["--check"]) == 0
    out.write_text(out.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    assert explainer.main(argv + ["--check"]) == 1


def test_a_broken_pack_is_refused_by_the_command_line_too(tmp_path):
    broken = tmp_path / "broken.json"
    a_pack = _sample()
    a_pack["format"] = "proof-pack/1"
    broken.write_text(json.dumps(a_pack), encoding="utf-8")
    assert explainer.main(["--pack", str(broken), "--out", str(tmp_path / "x.html")]) == 1
    assert not (tmp_path / "x.html").exists()
