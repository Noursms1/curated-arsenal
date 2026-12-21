#!/bin/sh
# Copy the six readers, everything they load, and nothing else into $1.
#
# This runs in the build stage, which is a full Debian with a package manager.
# The stage it fills is `scratch`: the image that runs has no shell, no package
# manager, no coreutils and no compiler, because the only way to add a seventh
# capability to it would be to change this file and rebuild.
#
# Every library is found with `ldd` against the original binary rather than
# listed by hand, so a base bump that relinks a reader does not leave the copy
# with a missing dependency: the build either carries the new library or the
# image fails its own test.
set -eu

out="${1:?usage: harvest.sh <output-directory>}"
mkdir -p "$out/usr/bin" "$out/etc" "$out/usr/share/security-lab"

copy_lib() {
    lib="$1"
    [ -e "$out$lib" ] && return 0
    mkdir -p "$out$(dirname "$lib")"
    cp -L "$lib" "$out$lib"
}

copy_libs_for() {
    # The absolute paths ldd names, which is where the loader looks for them. A
    # header line ("path/to/file.so:") starts with a slash too, so a trailing
    # colon is excluded rather than copied as if it were a library.
    ldd "$@" 2>/dev/null |
        awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^\// && $i !~ /:$/) print $i }' |
        sort -u | while IFS= read -r lib; do copy_lib "$lib"; done
}

for bin in /usr/bin/identify /usr/bin/strings /usr/bin/readelf /usr/bin/objdump; do
    cp -L "$bin" "$out/usr/bin/"
    copy_libs_for "$bin"
done

# ImageMagick loads its coders as modules and reads its configuration at run
# time, so `identify` cannot open a PNG with the binary alone. These are
# ImageMagick's own code and data, not another program: without them the sixth
# reader does not work, and with them nothing else becomes reachable.
for dir in /etc/ImageMagick-6 /usr/lib/x86_64-linux-gnu/ImageMagick-6* /usr/share/ImageMagick-6; do
    [ -e "$dir" ] || continue
    mkdir -p "$out$(dirname "$dir")"
    cp -a "$dir" "$out$dir"
done

# The coder modules are shared objects of their own, and they link libpng,
# libjpeg and friends. Resolved against the originals, before anything is copied.
find /usr/lib/x86_64-linux-gnu -maxdepth 1 -name 'ImageMagick-6*' -type d 2>/dev/null |
while IFS= read -r modules; do
    find "$modules" -name '*.so' -type f 2>/dev/null
done | xargs -r ldd 2>/dev/null |
    awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^\// && $i !~ /:$/) print $i }' | sort -u |
    while IFS= read -r lib; do copy_lib "$lib"; done

# What the image was built from, readable inside it. A test compares this with
# the file in the repository, so a base bump that changes a package version is a
# failing build rather than a silent change in what the boundary is made of.
dpkg-query -W -f='${Package} ${Version}\n' binutils imagemagick libc6 libc-bin \
    > "$out/usr/share/security-lab/packages.txt"
