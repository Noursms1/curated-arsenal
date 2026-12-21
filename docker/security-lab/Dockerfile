# The security_lab image: six read-only readers and their libraries, nothing else.
#
# The second stage is the product. The first installs the packages that carry the
# six binaries; the second is `scratch` and receives only those binaries, the
# shared objects they load, ImageMagick's own coders, and a manifest of what was
# installed. There is no shell, no package manager, no coreutils, no network
# client and no compiler in the image that runs, so a reader that was compromised
# would find nothing in its own image to turn into a second capability.
#
# Pinned by digest, not by tag: `debian:bookworm-slim` moves, and an image whose
# base moved underneath it is not the image the containment tests passed. The
# package versions the build resolved are written to
# /usr/share/security-lab/packages.txt and compared against the copy in this
# directory by tests/test_security_lab_container.py.
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS build

ENV DEBIAN_FRONTEND=noninteractive
# `--no-install-recommends` matters here: the recommends of imagemagick are a
# desktop's worth of delegates, and every one of them would be a program the
# allow-list did not name.
#
# The package versions are not pinned on this line, and the reason is written
# down rather than left to be guessed: a security update to imagemagick moves the
# only version in the archive, so a hard pin is a build that stops working on a
# day nobody chose. What pins the result is `packages.txt` in this directory: the
# build records what it actually installed, and a test compares the image against
# that file. A base or archive that changed underneath the image is then a failing
# test rather than a silent change in what the boundary is made of.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        binutils \
        imagemagick \
 && rm -rf /var/lib/apt/lists/*

COPY harvest.sh /usr/local/bin/harvest.sh
RUN chmod 0755 /usr/local/bin/harvest.sh \
 && /bin/sh /usr/local/bin/harvest.sh /out \
 && test -x /out/usr/bin/identify \
 && test -x /out/usr/bin/strings \
 && test -x /out/usr/bin/readelf \
 && test -x /out/usr/bin/objdump

FROM scratch

# The allow-list in engine/security_lab.py names these four paths and no other.
COPY --from=build /out/ /

LABEL org.opencontainers.image.title="curated-arsenal security_lab" \
      org.opencontainers.image.description="Six read-only binary and file readers for one bind-mounted file. No shell, no package manager, no network client." \
      org.opencontainers.image.source="https://github.com/Noursms1/curated-arsenal"

# No ENTRYPOINT on purpose. The reader is chosen by engine/security_lab.py from
# its allow-list and passed with --entrypoint, so the image itself cannot be run
# into an arbitrary command: `docker run <image>` with no entrypoint has nothing
# to execute and exits 127.
