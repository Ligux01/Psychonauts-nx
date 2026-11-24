#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$ROOT"
OUT="$ROOT/build/${PSYCHONAUTS_APPLICATION_OUTPUT:-switch-application-display}"
mkdir -p "$OUT" "$ROOT/build/tmp"
export TMPDIR="$ROOT/build/tmp" PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$ROOT/build/recomp-deps"
IMAGE=${PSYCHONAUTS_SWITCH_IMAGE:-551247dfe0524421b8cb608117a767c77823e76608fa2058f0eb5d5398293641}
podman image inspect "$IMAGE" > "$OUT/container-image.json"
case "${1:-}" in
  "") python3 tools/switch/prepare_switch_application.py; python3 tools/switch/preflight_switch_application.py ;;
  --prepared) test -s "$OUT/preparation.json" ;;
  *) echo "Usage: sh tools/switch/build-switch-application.sh [--prepared]" >&2; exit 2 ;;
esac
if ! podman run --rm --pull=never --network=none --read-only --tmpfs /tmp \
  -v "$ROOT:/src:ro" -v "$OUT:/out:rw" -w /src --entrypoint sh "$IMAGE" -c '
    set -eu
    /opt/devkitpro/devkitA64/bin/aarch64-none-elf-gcc --version
    cmake -S /src/diagnostics/switch_application -B /out -G Ninja \
      -DCMAKE_TOOLCHAIN_FILE=/opt/devkitpro/cmake/Switch.cmake -DCMAKE_BUILD_TYPE=Release
    cmake --build /out -j 2
    /opt/devkitpro/devkitA64/bin/aarch64-none-elf-readelf -h /out/psychonauts_startup.elf
  ' > "$OUT/build.log" 2>&1; then
    echo "Startup build failed: build/switch-application-display/build.log" >&2; exit 1
fi
python3 tools/switch/verify_switch_application.py
