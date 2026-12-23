---
name: macho-surface
capability: Read an iOS binary's classes, selectors, dylibs, symbols and strings without a device
tool: macho_surface
order: 7
proves: ground-truth equality against a Mach-O written byte by byte, and a refusal on fat and truncated files
why: Last because it is the one capability with no live target: nothing in the estate today is an iOS asset. It is built now so an iOS program does not start from nothing, and its refusals are the part that matters most - a fat binary read as thin describes one architecture as if it were the app.
---

# Mach-O surface

## What it answers

What an app binary inside an IPA carries: the Objective-C classes it defines, the
selectors they answer, the frameworks it links, the symbols it exports, the strings
it holds, whether it is code signed, and whether it is position independent.

Selectors and class names are where an iOS review starts, because they name the
surface a URL scheme or a pasteboard read would reach. The strings say which hosts
the app talks to and whether it carries certificate material.

## Preconditions

- The Mach-O file on disk, extracted from an IPA that recon already received.
- A thin binary. A fat binary holding several architectures is refused, not read
  from its first slice: describing one slice as the whole app is a wrong answer
  that looks like a complete one.
- No device, no jailbreak, no disassembler, no network.

## Commands

```sh
python data/scripts/macho_surface.py --binary SAMPLE --json
python data/scripts/macho_surface.py --binary Payload/App.app/App
```

## The proving step

Two checks:

1. **Ground truth.** The sample is a Mach-O written field by field in
   `tests/re_fixtures.py`: two dylibs, two symbols, one class, two selectors, two
   strings, a code-signature command and the PIE flag. The test asserts each set
   exactly, so a parser that guessed at load-command sizes would misalign and fail
   rather than return something plausible.
2. **Refusals that are the point.** A file truncated inside its load commands must
   be refused as `truncated`, and a fat binary must be refused as `fat_binary`. A
   partial parse reported as a complete answer is the failure this layer exists to
   prevent, and the test asserts the refusal class, not just a non-zero exit.

## The worked example

fixture: `re_fixtures.build_macho()` and `re_fixtures.build_macho(truncated=True)`
command: `python data/scripts/macho_surface.py --binary SAMPLE --json`
check: `tests/test_macho_surface.py::test_the_three_sections_and_the_signature_are_read_as_written`

## Refusal classes

- `not_a_local_file` - a URL, or a path that is not a readable file.
- `not_a_macho` - the file does not start with a Mach-O magic.
- `fat_binary` - several architectures in one file; extract one before reading it.
- `truncated` - the header, the load commands or the symbol table ends past the end of the file.
- `unreadable` - the file exists and could not be read.
