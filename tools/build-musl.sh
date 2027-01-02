#!/bin/sh
# MuseOS C userland build: unmodified musl libc.
#
# Downloads the pinned musl release, verifies its SHA-256, builds
# it once into userland/c/.musl/ (gitignored cache), then compiles
# the C demos in userland/c/ two ways:
#
#   * static PIEs (helloc/cfile/wc/netdemo/netdemo6/threads/paths/spawn/prio/pgcache/sigdemo/ttydemo): linked by hand
#     with rcrt1.o, self-relocating, no PT_INTERP. (musl-gcc
#     -static-pie always adds -dynamic-linker, hence the manual
#     link.)
#   * dynamic programs (dynhello/dynfoo/dynbar): PT_INTERP =
#     /lib/ld-musl-x86_64.so.1, DT_NEEDED libc.so (+ libfoo.so for
#     dynfoo, libbar.so for dynbar). The kernel loads ld-musl
#     (which is libc.so) as a second image; ld-musl then resolves
#     the rest from /lib on the FAT disk. libbar.so goes on the
#     disk under /ALT only (not /lib), so dynbar demonstrates
#     both ld-musl's missing-library error path (default search)
#     and LD_LIBRARY_PATH steering it to /alt (0.16.0 paths).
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

# libc.so in the check: caches built before 0.15.0 used
# --disable-shared and must be rebuilt for dynamic linking.
if [ ! -f "$PREFIX/lib/libc.a" ] || [ ! -f "$PREFIX/lib/rcrt1.o" ] \
    || [ ! -f "$PREFIX/lib/libc.so" ]; then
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
        # --syslibdir inside the cache: otherwise `make install`
        # would drop ld-musl-x86_64.so.1 into the host's /lib.
        # The guest-visible interpreter path is set explicitly at
        # demo link time (-dynamic-linker /lib/ld-musl-x86_64.so.1).
        CC="$CC" ./configure --prefix="$PREFIX" \
            --syslibdir="$PREFIX/lib" >/dev/null
        make -j"$(nproc 2>/dev/null || echo 2)" >/dev/null
        make install >/dev/null
    )
fi

CFLAGS="-nostdinc -isystem $PREFIX/include -Os -Wall -Wextra"
LDFLAGS="-Wl,-z,max-page-size=4096 -Wl,-z,separate-code"

# Static PIE demos (rcrt1 self-relocation, no interpreter).
for prog in helloc cfile wc netdemo netdemo6 threads paths spawn prio pgcache sigdemo ttydemo; do
    echo "build-musl: compiling userland/c/${prog}.c -> userland/c/${prog}.elf (static PIE)"
    "$CC" $CFLAGS -fPIE -c "$C_DIR/${prog}.c" -o "$CACHE/${prog}.o"
    "$CC" -nostdlib -static-pie $LDFLAGS \
        -o "$C_DIR/${prog}.elf" \
        "$PREFIX/lib/rcrt1.o" "$PREFIX/lib/crti.o" "$CACHE/${prog}.o" \
        -L"$PREFIX/lib" -lc -lgcc "$PREFIX/lib/crtn.o"
done

# Shared libraries for the dynamic demos. libfoo.so goes on the
# disk at /lib/libfoo.so; libbar.so at /ALT/libbar.so only, so
# the default library search cannot find it.
for lib in foo bar; do
    echo "build-musl: compiling userland/c/${lib}.c -> lib${lib}.so"
    "$CC" $CFLAGS -fPIC -c "$C_DIR/${lib}.c" -o "$CACHE/${lib}.o"
    "$CC" -nostdlib -shared $LDFLAGS -Wl,-soname,lib${lib}.so \
        -o "$C_DIR/lib${lib}.so" "$CACHE/${lib}.o" -L"$PREFIX/lib" -lc -lgcc
done

# Dynamic programs: PT_INTERP /lib/ld-musl-x86_64.so.1.
for prog in dynhello dynfoo dynbar; do
    echo "build-musl: compiling userland/c/${prog}.c -> userland/c/${prog}.elf (dynamic)"
    "$CC" $CFLAGS -fPIE -c "$C_DIR/${prog}.c" -o "$CACHE/${prog}.o"
    extra=""
    [ "$prog" = dynfoo ] && extra="-L$C_DIR -lfoo"
    [ "$prog" = dynbar ] && extra="-L$C_DIR -lbar"
    "$CC" -nostdlib -pie $LDFLAGS \
        -Wl,-dynamic-linker,/lib/ld-musl-x86_64.so.1 \
        -o "$C_DIR/${prog}.elf" \
        "$PREFIX/lib/crt1.o" "$PREFIX/lib/crti.o" "$CACHE/${prog}.o" \
        $extra -L"$PREFIX/lib" -lc -lgcc "$PREFIX/lib/crtn.o"
done
echo "OK: static PIE + dynamic C demos (musl ${MUSL_VERSION}); ld-musl at $PREFIX/lib/ld-musl-x86_64.so.1"
