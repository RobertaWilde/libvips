#!/usr/bin/env bash
# Build and run bench_libvips against a real libvips build.
#
# Usage: tests/bench_vs_libvips.sh [path/to/build-vips] [extra args...]
#
# Configures nothing: run the repository meson build first, e.g.
#   PYTHONPATH=$HOME/.local/lib/python3.14/site-packages \
#     meson setup build-vips -Dmodules=disabled -Dintrospection=disabled \
#       -Dexamples=false -Dtools=false -Dtests=false -Ddocs=false
#   ninja -C build-vips
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMP_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$COMP_DIR/../.." && pwd)"
VIPS_BUILD="${1:-$REPO_ROOT/build-vips}"
shift || true

VIPS_SO="$VIPS_BUILD/libvips/libvips.so.42.21.1"
if [[ ! -f "$VIPS_SO" ]]; then
    echo "bench_vs_libvips: $VIPS_SO not found; build libvips first" >&2
    exit 2
fi
if [[ ! -f "$COMP_DIR/build/libsecdetect.a" ]]; then
    make -C "$COMP_DIR" all >/dev/null
fi

GLIB_CFLAGS="$(pkg-config --cflags glib-2.0 gobject-2.0 2>/dev/null || true)"
GLIB_LIBS="$(pkg-config --libs glib-2.0 gobject-2.0 2>/dev/null || echo '-lglib-2.0 -lgobject-2.0')"

cc -std=c11 -O2 -g -Wall -Wextra \
    -I"$COMP_DIR/include" \
    -I"$REPO_ROOT/libvips/include" \
    -I"$VIPS_BUILD/libvips/include" \
    $GLIB_CFLAGS \
    "$SCRIPT_DIR/bench_libvips.c" \
    "$COMP_DIR/build/libsecdetect.a" \
    "$VIPS_SO" \
    $GLIB_LIBS -lm -lpthread \
    -Wl,-rpath,"$VIPS_BUILD/libvips" \
    -o "$COMP_DIR/build/bench_libvips"

"$COMP_DIR/build/bench_libvips" "$REPO_ROOT" "$@"
