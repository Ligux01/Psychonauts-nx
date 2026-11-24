#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$ROOT"
OUT="$ROOT/build/switch-engine-24b"
mkdir -p "$OUT" "$ROOT/build/tmp"
export TMPDIR="$ROOT/build/tmp" PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$ROOT/build/recomp-deps:$ROOT"
IMAGE=551247dfe0524421b8cb608117a767c77823e76608fa2058f0eb5d5398293641
python3 tools/switch/prepare_switch_engine24.py > "$OUT/prepare.log" 2>&1
python3 -c 'from tools.switch.preflight_switch_startup import run; from tools.switch.prepare_switch_engine24 import BUILD; from tools.graphics.window_host import WindowHost
with WindowHost():run(destination=BUILD,diagnostic="switch_engine")' > "$OUT/preflight.log" 2>&1
podman run --rm --pull=never --network=none --read-only --tmpfs /tmp -v "$ROOT:/src:ro" -v "$OUT:/out:rw" -w /src --entrypoint sh "$IMAGE" -c '
set -eu
cmake -S diagnostics/switch_engine -B /out -G Ninja -DCMAKE_TOOLCHAIN_FILE=/opt/devkitpro/cmake/Switch.cmake -DCMAKE_BUILD_TYPE=Release -DENGINE_VERSION=0.24.1 -DENGINE_NRO=psychonauts-engine24b.nro -DENGINE_TITLE="Psychonauts-NX Engine 24b"
cmake --build /out -j 2
/opt/devkitpro/devkitA64/bin/aarch64-none-elf-readelf -n /out/psychonauts_startup.elf
' > "$OUT/build.log" 2>&1
python3 -c 'from tools.switch.verify_switch_startup import verify; from tools.switch.prepare_switch_engine24 import BUILD; verify(destination=BUILD,nro_name="psychonauts-engine24b.nro",expected_title="Psychonauts-NX Engine 24b")'
sha256sum "$OUT/psychonauts-engine24b.nro"
