#!/bin/sh
# MuseOS C userland build: unmodified musl libc (static PIE).
#
# Downloads the pinned musl release, verifies its SHA-256, builds
# it once into userland/c/.musl/ (gitignored cache), then compiles
# the C demos in userland/c/ as self-relocating static PIEs
# (rcrt1.o) that the kernel loads through its Linux syscall layer.
#
# Why not `musl-gcc -static-pie`? musl's specs always add
# -dynamic-linker, producing PT_INTERP. Linking by hand with
# rcrt1.o gives a true static PIE with no interpreter.
#
# Requirements: Linux x86_64, gcc, curl or wget, tar, make.
# On other hosts (e.g. macOS) this script warns and skips, so a
# plain `make` still builds the kernel and Rust userland; the
# disk image then simply has no C demos. Verified on Linux only.
set -eu

MUSL_VERSION=1.2.5
MUSL_SHA256=a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4
MUSL_URL="https://musl.libc.org/releases/musl-${MUSL_VERSION}.tar.gz"

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
C_DIR="$ROOT/userland/c"
CACHE="$C_DIR/.musl"
PREFIX="$CACHE/prefix"
CC=${CC:-gcc}

if [ "$(uname -s)" != "Linux" ] || [ "$(uname -m)" != "x86_64" ]; then
    echo "build-musl: skipping C demos (needs Linux x86_64, this is $(uname -s) $(uname -m))" >&2
    echo "build-musl: kernel + Rust userland still build; disk has no C ELFs" >&2
    exit 0
fi
if ! command -v "$CC" >/dev/null 2>&1; then
    echo "build-musl: skipping C demos ($CC not found; install gcc to build them)" >&2
    exit 0
fi

if [ ! -f "$PREFIX/lib/libc.a" ] || [ ! -f "$PREFIX/lib/rcrt1.o" ]; then
    mkdir -p "$CACHE"
    TARBALL="$CACHE/musl-${MUSL_VERSION}.tar.gz"
    if [ ! -f "$TARBALL" ]; then
        echo "build-musl: downloading musl ${MUSL_VERSION}"
        if command -v curl >/dev/null 2>&1; then
            curl -fsSL -o "$TARBALL.tmp" "$MUSL_URL"
        elif command -v wget >/dev/null 2>&1; then
            wget -q -O "$TARBALL.tmp" "$MUSL_URL"
        else
            echo "build-musl: need curl or wget to download musl" >&2
            exit 1
        fi
        mv "$TARBALL.tmp" "$TARBALL"
    fi
    echo "build-musl: verifying SHA-256"
    if command -v sha256sum >/dev/null 2>&1; then
        echo "${MUSL_SHA256}  ${TARBALL}" | sha256sum -c - >/dev/null
    else
        echo "${MUSL_SHA256}  ${TARBALL}" | shasum -a 256 -c - >/dev/null
    fi
    rm -rf "$CACHE/musl-${MUSL_VERSION}"
    tar -xzf "$TARBALL" -C "$CACHE"
    echo "build-musl: building musl ${MUSL_VERSION} (one-time, cached in userland/c/.musl)"
    (
        cd "$CACHE/musl-${MUSL_VERSION}"
        CC="$CC" ./configure --prefix="$PREFIX" --disable-shared >/dev/null
        make -j"$(nproc 2>/dev/null || echo 2)" >/dev/null
        make install >/dev/null
    )
fi

for prog in helloc cfile wc netdemo threads; do
    echo "build-musl: compiling userland/c/${prog}.c -> userland/c/${prog}.elf"
    "$CC" -nostdinc -isystem "$PREFIX/include" -fPIE -Os -Wall -Wextra \
        -c "$C_DIR/${prog}.c" -o "$CACHE/${prog}.o"
    "$CC" -nostdlib -static-pie \
        -Wl,-z,max-page-size=4096 -Wl,-z,separate-code \
        -o "$C_DIR/${prog}.elf" \
        "$PREFIX/lib/rcrt1.o" "$PREFIX/lib/crti.o" "$CACHE/${prog}.o" \
        -L"$PREFIX/lib" -lc -lgcc "$PREFIX/lib/crtn.o"
done
echo "OK: userland/c/helloc.elf userland/c/cfile.elf userland/c/wc.elf userland/c/netdemo.elf userland/c/threads.elf (musl ${MUSL_VERSION} static PIE)"
