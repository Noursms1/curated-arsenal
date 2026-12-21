# Security Lab

Reads one untrusted file with six read-only readers - ImageMagick's identify and binutils' strings, readelf and objdump - inside a container whose only input is that file, mounted read-only, with no network, a read-only root, every capability dropped, no new privileges, 256 MB of memory, 64 pids and a wall clock clamped at 60 seconds.

- **Group:** `binary_analysis`
- **Verified:** built and run in the CI job `security_lab image`; each containment property is tripped, not asserted
- **Checked:** 2026-12-21 against a constructed ELF and a constructed PNG, and against a probe binary that tries to leave the boundary
- **Example:** `python security_lab.py --reader strings --file ./sample.bin --json`
- **Merge state:** canonical

## What it is

`engine/security_lab.py` holds the allow-list and builds the one command that can
start a container. `data/scripts/security_lab.py` is the registered tool that
calls it. Nothing else in the repository starts a container, and no request can
name a binary: the reader is one of six keys, the executable path and its
arguments come from the table in the engine, and the only thing composed from the
request is the file's own basename.

The image is `docker/security-lab/Dockerfile`, pinned to a base digest, built in
two stages so the image that runs is `scratch`: it holds the four binaries, the
shared objects they load, ImageMagick's own coders, and a manifest of the
packages it was built from. There is no shell, no package manager, no coreutils
and no network client in it, so a reader that was compromised would have nothing
in its own image to turn into a second capability.

## What was checked, and how

The point of the exercise is that a flag on a command line is not containment. A
test that asserts `--network none` was passed has proved nothing about the
network. So each property is demonstrated by trying to do the forbidden thing
from inside the boundary, and each probe is run a second time **without** the
boundary so that a probe which cannot pass is not mistaken for a property that
holds.

| property | the probe, from inside the container | the control |
| --- | --- | --- |
| network disabled | connect to a public address and to loopback; read the interface list | the same probe with a network attached connects |
| read-only root | create a file in `/tmp`, `/root` and `/etc` | the same probe without `--read-only` writes |
| capabilities dropped | `mount()` and the effective capability set the kernel reports | the same probe as root with default capabilities |
| no new privileges | the kernel's own `NoNewPrivs` flag, and a set-user-id exec that must not gain | — |
| memory limit | allocate and touch 400 MB | the same allocation without `--memory` succeeds |
| pids limit | fork in a loop and count how far it gets | the same loop without `--pids-limit` runs further |
| wall clock | a reader that never returns; the run is killed and the container is stopped | a short read finishes |

Two further checks are on the image rather than on a run: that no shell exists in
it (`/bin/sh`, `/bin/bash`, `apt`, `curl` absent), and that its package manifest
is the one in this directory, so a base bump that changes what the image is made
of is a failing build instead of a silent change.

The six readers are exercised through `engine.runner`, against the constructed
ELF in `tests/re_fixtures.py` and a PNG written by the test, and each one has to
report something only that input would produce: the machine and entry point for
`headers`, a section name for `sections`, an exported symbol for `symbols`, a
marker string for `strings`, an instruction mnemonic for `disassemble`, and the
dimensions for `identify`.

## The gate is outside, and it still applies

A file is not a host, so the scope check has nothing to match it against. That
used to mean a local-file run started with nothing asked at all. The run route now
requires the program the file is being read for and applies the program's own
rule to it, through the same helper a host run uses: one definition, so the route
and the suggestion panel cannot drift apart. The offline class is exempt from a
ban on automated scanners, because that sentence forbids the scanner and not the
reading of a file the program shipped, and it is bound by `report_only`, because a
program that accepts no testing has not accepted this either.

## Declared limits

- A container runtime and a pre-built image are required. Without either, the tool
  refuses (`no_container_runtime`, `image_absent`) and reads nothing. It never
  falls back to running a reader on the host, because that fallback is the
  boundary gone.
- A run never pulls an image (`--pull never`), so a run cannot reach a registry.
- The allow-list is six names. A seventh is an edit to `engine/security_lab.py`
  and a review, not a flag.
- Containment says nothing about correctness. A sandboxed wrong answer is still a
  wrong answer, and this tool reports what a reader printed, with its exit code.
- A reader that exits non-zero is `failed`, not a clean file. `objdump` refusing a
  file that is not an ELF has answered a question; it has not found nothing.
- The image is built on x86-64 and carries that architecture's binaries. A
  deployment on another architecture needs its own build.

## Where it can mislead

The six readers are file readers, not decompilers: `disassemble` gives
instructions, not meaning, and the claim that a recovered function does what it
appears to do still needs a runtime or a second tool, which this layer does not
carry. `identify` on a binary is not a check that the binary is safe, it is a
check that ImageMagick could recognise the format. And the boundary is a
container: it is a strong answer to a hostile file, not a claim that the kernel
under it is unbreakable, and nothing here says a reader's output is a finding.
