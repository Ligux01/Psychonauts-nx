#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$ROOT"
OUT=$(realpath -m "${1:?Give a fresh build output directory}")
mkdir "$OUT"
PYTHONPATH=.:build/recomp-deps PYTHONDONTWRITEBYTECODE=1 python3 tools/switch/prepare_gl_spike.py "$OUT"
IMAGE=551247dfe0524421b8cb608117a767c77823e76608fa2058f0eb5d5398293641
podman run --rm --pull=never --network=none --read-only --tmpfs /tmp \
    -v "$ROOT:/src:ro" -v "$OUT:/out:rw" -w /src --entrypoint sh "$IMAGE" -c '
set -eu
nice -n 10 cmake -S diagnostics/switch_gl_spike -B /out -G Ninja \
    -DCMAKE_TOOLCHAIN_FILE=/opt/devkitpro/cmake/Switch.cmake -DCMAKE_BUILD_TYPE=Release
nice -n 10 cmake --build /out -j 2
/opt/devkitpro/devkitA64/bin/aarch64-none-elf-readelf -n /out/gl_spike.elf
' > "$OUT/build.log" 2>&1
(cd "$OUT" && sha256sum psychonauts-m3-gl-spike-v1.nro gl_spike.elf gl_spike.map > SHA256SUMS)
cat "$OUT/SHA256SUMS"
