# Binding Map

Recovers the binding sites a compiled front-end bundle reads, with a code location for each.

- **Group:** `code_analysis`
- **Output class:** none of the library's classes. It produces a code location - where a compiled
  bundle reads a binding - which is evidence another tool's class is built on, not a class itself.
- **Verified:** no network - reads a file it is given; ran on a 4.5 MB bundle in under a second
- **Checked:** 2026-12-21 against the kartaview bundle named in `cases/kartaview-binding-map.json`
- **Example:** `python binding_map.py --bundle app.js --name deviceId --query sequence`
- **Merge state:** canonical

## What it was checked against

A live bundle served by a program's own site, and a synthetic fixture with a known
template: one binding it must find, one field name that exists only as a string
literal it must not report, and one computed read it must name as unrecovered.

## Declared limits

Zero network requests: the tool reads a file it is given. It recovers AOT-style
output - the template-context reads a compiler emits - and returns "not recovered"
when it cannot, rather than a shorter list that looks complete. A string literal is
never reported as a binding.

## Where it can mislead

It found nothing in the bundle it was first pointed at, because that output does not
use a marker it recognises. The honest reading is that the bundle cannot tell us,
not that the component binds nothing, and the tool's own output says so.
