#!/usr/bin/env python3
"""Measure what Direct3D 9's fixed-function stages do with D3DTA_TEXTURE and no texture bound.

Usage (repository root, WSL with MSYS2's ucrt64 compiler): python3 tools/windows/capture_d3d9_ffp_unbound.py build/NEW
Builds tools/windows/capture_d3d9_ffp_unbound.c as a 64-bit Windows program, runs it (a HAL
device on this machine's GPU) and writes manifests/windows/d3d9_ffp_unbound_reference.json.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
GCC = "/mnt/c/msys64/ucrt64/bin/gcc.exe"
SOURCE = ROOT / "tools/windows/capture_d3d9_ffp_unbound.c"


def main():
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True)
    (out / "probe.c").write_bytes(SOURCE.read_bytes())
    subprocess.run([GCC, "-O1", "-Wall", "-o", "probe.exe", "probe.c", "-ld3d9", "-lgdi32", "-luser32"], cwd=out, check=True)
    os.chmod(out / "probe.exe", 0o755)
    done = subprocess.run([str(out / "probe.exe")], cwd=out, capture_output=True, text=True, timeout=60, check=True)
    result = json.loads(done.stdout)
    reference = dict(source_sha256=hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
                     probe_sha256=hashlib.sha256((out / "probe.exe").read_bytes()).hexdigest(), result=result,
                     reading="a stage that reads D3DTA_TEXTURE with no texture bound ends the stages: it and every "
                             "later stage are skipped and the colour reaching it is the output (select, modulate, "
                             "stage1 and after all give the diffuse colour; control gives the texture factor)")
    (ROOT / "manifests/windows/d3d9_ffp_unbound_reference.json").write_text(json.dumps(reference, indent=2) + "\n")
    print(json.dumps(reference, indent=2))


if __name__ == "__main__":
    main()
