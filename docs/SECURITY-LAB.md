# The security lab: one file, six readers, one container

`engine/security_lab.py` is the only place in this repository that starts a
container. It exists because a parser is the part of a reader an attacker gets to
feed: `strings`, `readelf`, `objdump` and ImageMagick's `identify` all read a file
whose contents nobody vouched for, and a bug in one of them is reached by the file
it is reading. The boundary around them is the answer to that, and it is built to
be shown rather than described.

- The allow-list is six names: `identify`, `strings`, `headers`, `sections`,
  `symbols`, `disassemble`. The binary, its path and its arguments come from a
  table in the engine. A caller names a reader and a file, and nothing else.
- The image is `docker/security-lab/Dockerfile`, pinned to a base digest. Its
  second stage is `scratch`: it holds four binaries, the shared objects they load,
  ImageMagick's own coders, and a manifest of what it was built from. No shell, no
  package manager, no coreutils, no network client, no compiler.
- The target is one file, bind-mounted read-only at `/target/<name>`. Not its
  directory: the container sees the file it was asked to read and nothing beside it.
- The run has no network, a read-only root, `cap_drop ALL`, `no-new-privileges`, an
  unprivileged uid, 256 MB of memory, 64 pids, `--pull never` so it cannot reach a
  registry, a wall clock clamped at 60 seconds and a 512 MB input cap.
- A client killed at its wall clock is not a container stopped, so a timeout is
  finished by name: `docker kill`, then `docker rm -f`.

## What is proven, and by which test

A test that asserts a flag was passed proves the flag was passed. The properties
are demonstrated by trying to do the forbidden thing from inside the boundary, with
a **control run** beside each probe that omits the boundary's flag: a probe that
cannot pass is never mistaken for a property that holds.

| property | how it is tripped | test |
| --- | --- | --- |
| the six readers work | each one reads a constructed ELF, a constructed PNG or a compiled program and reports what only that input would produce | `test_the_six_readers_work_on_a_real_input` |
| network disabled | a probe opens a socket to a public address; it must fail with `ENETUNREACH` and `/proc/net/dev` must show no interface but loopback; the control shows an interface and no `ENETUNREACH` | `test_a_connection_attempt_from_inside_fails` |
| read-only root | a probe creates a file at `/tmp` and at `/`; both must fail with `EROFS`; the control writes | `test_a_write_outside_the_mount_fails` |
| capabilities dropped | a probe reports the kernel's `CapEff` for itself: zero, against a non-zero control | `test_no_capability_survives_and_no_new_privilege_is_gained` |
| no new privileges | the kernel's own `NoNewPrivs` is 1, against 0 in the control | same test |
| memory limit | a probe allocates and touches 400 MB under a 256 MB limit and must not finish; the control allocates it | `test_the_memory_limit_is_hit` |
| pids limit | a probe forks until it is refused and reports how far it got: fewer than the limit, against a control that reaches the probe's own ceiling | `test_the_pids_limit_is_hit` |
| wall clock | a reader that never returns is killed at its clock, and no container is left behind | `test_a_run_past_its_wall_clock_is_stopped_and_leaves_no_container` |
| the image is closed | no shell, no package manager, no network client; `/usr/bin` holds the four allow-listed binaries and nothing else | `test_the_image_has_no_shell_and_no_package_manager`, `test_the_image_carries_only_the_four_allow_listed_binaries` |
| the image is what it says | the package manifest inside the image matches `docker/security-lab/packages.txt`, so a base bump that changes the image is a failing build | `test_the_image_manifest_is_the_one_in_the_repository` |

Those tests need a Docker daemon and the built image, so they live in
`tests/test_security_lab_container.py` and are run by the CI job
`security_lab image`. They are excluded from the default suite **by name with that
reason**, as `CONTRIBUTING.md` requires. The rest of the contract - the closed
allow-list, the flags, the mount, the caps, the caps on input and output, the kill
by name - is checked without a container in `tests/test_security_lab.py`.

## The program's rule still applies

A file is not a host, so the scope check has nothing to match it against, and a
local-file run used to start with nothing asked at all. The run route now requires
the program the file is being read for and applies the program's own rule through
the same helper a host run uses, so the route and the suggestion panel cannot drift
apart.

The tool is registered as `offline` in `config/program_rules.json`, which does two
things and no more:

- a ban on automated scanners does not reach it, because that sentence forbids the
  scanner, not the reading of a file the program shipped;
- a program that accepts reports and not testing **does** reach it, because that is
  a statement about whether work is done on the program's behalf at all.

With no readable policy text the verdict is `unknown`, and unknown refuses unless
the caller opts into the attested path. That is the same direction every other gate
in this repository refuses in.

## What this does not claim

- **Containment is not correctness.** A sandboxed wrong answer is still a wrong
  answer. The tool reports what a reader printed, with its exit code, and a reader
  that exits non-zero is a failed read rather than a clean file.
- **A container is not a proof about the kernel under it.** It is a strong answer
  to a hostile file and nothing more.
- **The readers are file readers, not decompilers.** `disassemble` gives
  instructions, not meaning; a claim about what a function does still needs a
  runtime or a second tool, which this layer does not carry.
- **The image is built for x86-64.** Another architecture needs its own build, and
  the manifest comparison is what would say so.
- **A host without a Docker daemon or the image refuses.** `no_container_runtime`
  and `image_absent` are refusals, not fallbacks: nothing reads the file on the
  host instead.
