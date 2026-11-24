#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
OUT="$ROOT/build/switch-lifecycle-probe-24"
mkdir -p "$OUT"
cd "$ROOT"
PYTHONDONTWRITEBYTECODE=1 python3 -c 'from tools.graphics.window_host import prepare; import json; from pathlib import Path; p=Path("build/switch-lifecycle-probe-24"); (p/"provider.json").write_text(json.dumps(prepare(p),indent=2))'
IMAGE=551247dfe0524421b8cb608117a767c77823e76608fa2058f0eb5d5398293641
podman run --rm --pull=never --network=none --read-only --tmpfs /tmp -v "$ROOT:/src:ro" -v "$OUT:/out:rw" -w /src --entrypoint sh "$IMAGE" -c '
set -eu
cmake -S diagnostics/switch_lifecycle_probe -B /out -G Ninja -DCMAKE_TOOLCHAIN_FILE=/opt/devkitpro/cmake/Switch.cmake -DCMAKE_BUILD_TYPE=Release
cmake --build /out -j 2
/opt/devkitpro/devkitA64/bin/aarch64-none-elf-readelf -n /out/lifecycle_probe.elf
' > "$OUT/build.log" 2>&1
sha256sum "$OUT/psychonauts-lifecycle-probe.nro"
