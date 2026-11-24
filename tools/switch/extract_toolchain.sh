#!/bin/sh
# Copies the Switch toolchain (devkitA64, libnx, the Switch portlibs, devkitPro's CMake files and
# tools) out of the pinned devkitpro/devkita64 image into build/devkitpro, about 0.7 GB, so the
# build tools can call the compiler directly (target "switch", tools/pipeline/arm64_audit.py).
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
IMAGE=551247dfe0524421b8cb608117a767c77823e76608fa2058f0eb5d5398293641
OUT="$ROOT/build/devkitpro"
[ -e "$OUT" ] && { echo "$OUT exists; remove it first to extract again" >&2; exit 1; }
mkdir -p "$OUT/portlibs"
C=$(podman create --pull=never "$IMAGE" true)
trap 'podman rm "$C" >/dev/null' EXIT
for p in devkitA64 libnx cmake tools switchvars.sh devkita64.sh; do podman cp "$C:/opt/devkitpro/$p" "$OUT/"; done
podman cp "$C:/opt/devkitpro/portlibs/switch" "$OUT/portlibs/"
"$OUT/devkitA64/bin/aarch64-none-elf-gcc" --version | head -1
