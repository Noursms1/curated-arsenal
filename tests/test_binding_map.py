"""The binding extractor is tested the way it will fail.

A tool that reports a dead string as a binding is worthless for the question it was
built for, and a tool that silently returns a short list when it cannot resolve a
template is worse than one that returns nothing. So the fixture is a small bundle
with three things in it: a binding it must find, a field name that exists only as a
string literal it must not report, and a computed read it must name as unrecovered.
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "data", "scripts"))

import binding_map  # noqa: E402

FIXTURE = """
var _c0 = ["deviceId", "class", "name"];
function Panel_Template(rf, ctx) {
  if (rf & 1) {
    i0.ɵɵelementStart(0, "div", 0);
    i0.ɵɵtext(1);
    i0.ɵɵelementEnd();
  }
  if (rf & 2) {
    const ctx_r0 = i0.ɵɵnextContext();
    i0.ɵɵproperty("title", ctx_r0.sequence.device.name);
    i0.ɵɵtextInterpolate1(" ", ctx_r0.sequence.geometry.address, " ");
    i0.ɵɵadvance(1);
    i0.ɵɵtextInterpolate(ctx_r0.photo.fileurl);
  }
}
const labels = {"deviceId": "Device", "class": "row"};
"""


def test_a_binding_site_is_found_and_a_dead_string_is_not():
    result = binding_map.analyse(FIXTURE, names=("deviceId",))
    assert "sequence.device.name" in result["bindings"]
    assert "sequence.geometry.address" in result["bindings"]
    assert "photo.fileurl" in result["bindings"]
    assert "deviceId" not in result["bindings"], "a name inside a string literal is not a binding"
    assert result["literal_only"] == {"deviceId": "literal-only"}


def test_each_binding_carries_a_location_a_reader_can_check():
    result = binding_map.analyse(FIXTURE)
    where = result["bindings"]["sequence.device.name"]
    line = FIXTURE.split("\n")[where["line"] - 1]
    assert "sequence.device.name" in line


def test_a_computed_read_is_named_as_unrecovered_rather_than_dropped():
    bundle = "function T(rf, ctx) { return ctx[ctx.key]; }"
    result = binding_map.analyse(bundle)
    assert result["dynamic_reads"], "a computed read has to be recorded"
    assert result["unrecovered"] and "cannot be resolved" in result["unrecovered"]


def test_a_bundle_with_no_marker_claims_nothing():
    result = binding_map.analyse("const x = {deviceId: 1}; console.log('deviceId');")
    assert result["bindings"] == {}
    assert result["unrecovered"] and "no binding marker" in result["unrecovered"]
    assert binding_map.reads(result, "deviceId") == []


def test_a_query_answers_whether_a_path_is_read_at_all():
    result = binding_map.analyse(FIXTURE)
    assert binding_map.reads(result, "sequence.device") == ["sequence.device.name"]
    assert binding_map.reads(result, "deviceId") == []


def test_a_comment_or_a_string_containing_the_marker_does_not_create_a_binding():
    bundle = '// ctx.sequence.device.id\nconst s = "ctx.sequence.device.id"; const real = ctx.photo.id;'
    result = binding_map.analyse(bundle)
    assert "photo.id" in result["bindings"]
    assert "sequence.device.id" not in result["bindings"]
