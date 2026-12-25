# The security lab: one file, six readers, one container - and a second image for packages

`engine/security_lab.py` and `engine/security_lab_deep.py` are the only places in
this repository that start a container. They exist because a parser is the part of
a reader an attacker gets to feed: `strings`, `readelf`, `objdump` and ImageMagick's
`identify` all read a file whose contents nobody vouched for, and a bug in one of
them is reached by the file it is reading. A DEX analyser and a decompiler are the
same problem with a larger surface. The boundary around them is the answer to that,
and it is built to be shown rather than described.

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
- **The stop is confirmed, and said when it cannot be.** A run killed at its wall
  clock is stopped by name and the kill is retried until the daemon no longer
  knows the container, because a client killed before the daemon has created the
  container is answered "no such container" and the container then appears and
  outlives the run. If the name is still listed when the wait ends, the refusal
  says so; a timed-out run then does not claim that nothing was left behind.

## The deep image: the readers a package needs

`engine/security_lab_deep.py` and `docker/security-lab-deep/` are the second
boundary, for Android packages. It is a second image and not a bigger first one,
because a Python package and two JVM programs bring interpreters that execute
arbitrary input - a different risk from a binary that reads bytes - and a proven
property weakened to admit a new tool is worse than a second boundary.

- **What is in it.** androguard 4.1.4 for the manifest as Android reads it (every
  component, whether it is exported, the permission that guards it, the filters it
  answers), the DEX tables and the certificate the package carries; apktool 3.0.3
  for the decoded manifest, the resource table and the config files; jadx 1.5.7 for
  what the code does with what it receives. Base image pinned by digest, the Python
  set pinned by version and hash in `requirements-deep.txt`, jadx and apktool
  pinned by the sha256 of the archive they were downloaded as, and the versions the
  build resolved recorded in `packages.txt` and compared by a test.
- **What it refuses by name.** `signature_verify` (apksigner - a certificate that
  is carried is not a signature that verifies), `resources_resolved` (aapt2),
  `native_surface` (the first image's readers over extracted `lib/*.so`),
  `intent_taint` (a dataflow engine), `secrets_scan` (yara over every archive
  member). A report that is short because a tool was missing must not read like one
  that is short because there was nothing to find.
- **The boundary.** The package is one read-only bind mount; `/out` is the one
  writable path, a tmpfs of 512 MB mounted `noexec`, `nosuid`, `nodev`, so a
  decompiler can write a tree and nothing it writes can be run; no network, a
  read-only root, `cap_drop ALL`, `no-new-privileges`, 4 GB of memory, 512 pids,
  `--pull never`, and a wall clock per reader clamped at 900 seconds.
- **Why those caps.** Measured, not chosen: androguard parsed the 7 DEX of a 66 MB
  package in 18 s at about 890 MB peak, and jadx reached 27% of 15,848 classes in
  100 s at about 1.5 GB. The first image's 256 MB and 60 s would have refused every
  deep read as a timeout, and the refusal would have looked like a finding about
  the file.
- **What is proven, and where.** `tests/test_security_lab_deep_container.py`, in
  the CI job `security_lab deep image`: the image is built, the readers parse a
  real package, and each containment property is attempted with an uncontained
  control beside it. The probes run through the interpreter, not as a compiled
  binary, because that is what is new here: arbitrary code execution inside the
  container is the realistic worst case, and a script written to the output tmpfs
  cannot be executed. The image has no entrypoint and an empty CMD, so
  `docker run <image>` has nothing to run.
- **Limits.** A literal is attributed to the DEX it sits in, not to the class that
  holds it (`owner_resolved: false`): resolving the owner means walking every
  class's code items, which is minutes of work for a line of context. The
  decompiled tree never leaves the container - the summary carries counts, digests
  and evidence lines, and the tmpfs dies with it. A package whose manifest
  androguard's `APK` refuses is still read for its components from the archive
  directly, and the stage that failed says so. Native libraries are not read here.
- **Where it runs.** Not on the public app: like the first image it needs a host
  with a daemon, which is the execution worker (`docs/WORKER.md`). Until a worker
  is deployed, both container tools answer `tool_unavailable` in the product.
