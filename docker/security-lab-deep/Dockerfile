# The deep security_lab image: the readers a package needs, and the runtimes they need.
#
# This is not the first image made bigger. `docker/security-lab/` is `scratch`
# with four binaries, no shell and no interpreter, and its containment claims -
# no shell, four allow-listed binaries, a manifest compared against the
# repository - are true because there is nothing in it to run. A DEX analyser and
# a decompiler cannot live there: androguard is a Python package, jadx and
# apktool are JVM programs, and both bring an interpreter that executes arbitrary
# input. That is a different risk from a binary that reads bytes, so it gets its
# own image, its own caps, its own probes and its own CI job, and the first
# image's claims stay exactly as strong as they were.
#
# What is in it, by the question it answers:
#
#   components, behaviour, signing(carried)  androguard 4.1.4 - the manifest as
#                                            Android reads it, the DEX tables,
#                                            the certificate the package carries
#   components, config                       apktool 3.0.3 - the decoded manifest
#                                            as XML, the resource table, the
#                                            network security config, the backup
#                                            rules, the file-provider paths
#   behaviour                                jadx 1.5.7 - what the code does with
#                                            what it receives
#
# What is deliberately not in it, and the question each one leaves unanswered:
#
#   apksigner (Android build-tools)   does the signature verify, and which schemes
#                                     are present? The certificate is carried, not
#                                     verified, and the reader says so.
#   aapt2 (Android build-tools)       what does a resource reference resolve to?
#                                     apktool decodes the table, not the values.
#   yara                              secrets outside the DEX string pools.
#   a dataflow engine over DEX        does an exported component pass attacker
#                                     input into a sink?
#   ghidra, dex2jar, frida            native analysis, a second decompiler, and
#                                     execution - the last is refused outright:
#                                     the package is read, never run.
#
# Each gap is refused by name (`tool_absent`) rather than left as an empty result,
# because a report that is short because a tool was missing reads exactly like a
# report that is short because there was nothing to find.
#
# Pinned by digest, not by tag. The base is named by its manifest digest, the
# Python set by version and hash in `requirements-deep.txt`, and jadx and apktool
# by the sha256 of the archive each was downloaded as. The package versions the
# build resolved are written to /usr/share/security-lab-deep/packages.txt and
# compared against the copy in this directory by
# tests/test_security_lab_deep_container.py, the same way the first image records
# what it is made of.
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

ENV DEBIAN_FRONTEND=noninteractive \
    JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# The JVM is the only thing taken from the archive. `--no-install-recommends`
# keeps a desktop's worth of font and GUI packages out of a headless image, and
# the apt lists are removed so the image does not carry a package index it will
# never use again (there is no network at run time).
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        ca-certificates \
        openjdk-17-jre-headless \
 && rm -rf /var/lib/apt/lists/*

# The Python set, by version and hash. `--require-hashes` installs exactly this
# list and refuses anything the file does not name.
COPY requirements-deep.txt /tmp/requirements-deep.txt
# `--no-deps` is the trim, stated where it happens: androguard declares ipython,
# dataset and their trees for its interactive shell, and this image does not
# install them. Without the flag, `--require-hashes` refuses the build because a
# declared dependency is not in the hashed list - the resolver asking for packages
# the reader does not use.
RUN pip install --no-cache-dir --no-deps --require-hashes -r /tmp/requirements-deep.txt \
 && rm -f /tmp/requirements-deep.txt

# jadx and apktool, each checked against the sha256 it was pinned by before it is
# unpacked. A download that does not match fails the build: a tool that changed
# underneath the image is not the tool the probes passed.
RUN python - <<'PY'
import hashlib
import io
import os
import urllib.request
import zipfile

PINS = {
    "https://github.com/skylot/jadx/releases/download/v1.5.7/jadx-1.5.7.zip":
        "1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3",
    "https://github.com/iBotPeaches/Apktool/releases/download/v3.0.3/apktool_3.0.3.jar":
        "dbf930b076c6b9be08d57c449cacefc3bdd6b71ebd59b3066fc0e1f5b14f9423",
}

blobs = {}
for url, digest in PINS.items():
    with urllib.request.urlopen(url, timeout=180) as response:
        data = response.read()
    actual = hashlib.sha256(data).hexdigest()
    if actual != digest:
        raise SystemExit("sha256 mismatch for %s: %s" % (url, actual))
    blobs[url] = data

os.makedirs("/opt/jadx", exist_ok=True)
with zipfile.ZipFile(io.BytesIO(blobs[
        "https://github.com/skylot/jadx/releases/download/v1.5.7/jadx-1.5.7.zip"])) as archive:
    archive.extractall("/opt/jadx")
os.chmod("/opt/jadx/bin/jadx", 0o755)

os.makedirs("/opt/apktool", exist_ok=True)
with open("/opt/apktool/apktool.jar", "wb") as handle:
    handle.write(blobs[
        "https://github.com/iBotPeaches/Apktool/releases/download/v3.0.3/apktool_3.0.3.jar"])
PY

# The three readers. Each takes exactly one argument - the package - and prints a
# JSON summary; the runner's allow-list decides which one is reached, and the
# image itself has no entrypoint, so `docker run <image>` with nothing chosen has
# nothing to execute.
COPY dex_surface.py /opt/security-lab-deep/dex_surface.py
COPY manifest.sh /opt/security-lab-deep/manifest.sh
COPY decompile.sh /opt/security-lab-deep/decompile.sh
RUN chmod 0755 /opt/security-lab-deep/dex_surface.py \
              /opt/security-lab-deep/manifest.sh \
              /opt/security-lab-deep/decompile.sh \
 && mkdir -p /usr/share/security-lab-deep \
 && { \
        echo "# what this image is made of; compared against docker/security-lab-deep/packages.txt"; \
        dpkg-query -W -f='${Package} ${Version}\n' ca-certificates openjdk-17-jre-headless libc6; \
        pip freeze | grep -v -E '^(pip|setuptools|wheel)==' | sort; \
        echo "jadx 1.5.7"; \
        echo "apktool 3.0.3"; \
    } > /usr/share/security-lab-deep/packages.txt \
 && cat /usr/share/security-lab-deep/packages.txt

# No default command either. The base image's own CMD would run python3, so an
# image that only omitted ENTRYPOINT would still start something; with an empty
# CMD, `docker run <image>` has nothing to execute and docker refuses.
ENTRYPOINT []
CMD []

LABEL org.opencontainers.image.title="curated-arsenal security_lab deep" \
      org.opencontainers.image.description="The readers an Android package needs - androguard, jadx, apktool - in a container with one read-only input, one bounded tmpfs output and no network." \
      org.opencontainers.image.source="https://github.com/Noursms1/curated-arsenal"

# No ENTRYPOINT, for the first image's reason and one more: the reader is chosen
# by engine/security_lab_deep.py from its allow-list and passed with
# --entrypoint, so the image cannot be run into an arbitrary command - and with
# an interpreter inside, that property is the runner's, not the image's. It is
# proved in tests/test_security_lab_deep_container.py by executing code through
# the interpreter and watching it fail to leave.
