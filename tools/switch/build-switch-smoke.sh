#!/bin/sh
# Offline adaptation of references/sh2-nx/tools/build-switch.sh. No image pulls.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$ROOT"
OUT="$ROOT/build/switch-smoke"
mkdir -p "$OUT" "$ROOT/build/tmp"
export TMPDIR="$ROOT/build/tmp" PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$ROOT/build/recomp-deps"
IMAGE=${PSYCHONAUTS_SWITCH_IMAGE:-551247dfe0524421b8cb608117a767c77823e76608fa2058f0eb5d5398293641}
podman image inspect "$IMAGE" > "$OUT/container-image.json"
python3 tools/switch/prepare_switch_smoke.py
if ! podman run --rm --pull=never --network=none --read-only --tmpfs /tmp \
    -v "$ROOT:/src:ro" -v "$OUT:/out:rw" -w /src --entrypoint sh "$IMAGE" -c '
      set -eu
      /opt/devkitpro/devkitA64/bin/aarch64-none-elf-gcc --version
      cmake -S /src/diagnostics/switch_smoke -B /out -G Ninja \
        -DCMAKE_TOOLCHAIN_FILE=/opt/devkitpro/cmake/Switch.cmake -DCMAKE_BUILD_TYPE=Release
      cmake --build /out -j 2
      /opt/devkitpro/devkitA64/bin/aarch64-none-elf-readelf -h /out/psychonauts_smoke.elf
    ' > "$OUT/build.log" 2>&1; then
    echo "Switch build failed. Private diagnostics: build/switch-smoke/build.log" >&2
    exit 1
fi
test -s "$OUT/psychonauts-nx.nro"
python3 tools/switch/prepare_switch_smoke.py --verify-nro
sha256sum "$OUT/psychonauts-nx.nro"
echo "Built build/switch-smoke/psychonauts-nx.nro. Physical Switch execution is NOT verified."
