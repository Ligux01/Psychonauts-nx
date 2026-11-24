#!/usr/bin/env python3
"""Prepare two existing SH2 leaf groups and prior oracle cases for a local NRO.

All generated game code, fixtures, compiler logs and binaries stay in build/.
No replacement game functions or alternate translator are used.
"""
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.pipeline import function_manifest as M;from tools.validation import validate_manifest as W
from tools.validation import validate_sh2_backend as S;from tools.validation import validate_real_function as R
from tools.pipeline.arm64_audit import target_settings, binary_name

BUILD = W.V.ROOT / "build/switch-smoke"
GENERATED = BUILD / "generated"


def prepare():
    BUILD.mkdir(parents=True, exist_ok=True)
    GENERATED.mkdir(exist_ok=True)
    manifest = M.load()
    rows, bodies, functions = [], [], []
    for group, name, indices, golden in (
        ("gettop", "lua_gettop", (0, 3, 4), (0, 7, 31)),
        ("index", "luaA_index", (1, 2, 7), (0x10000, 0x10008, 0x11FF8)),
    ):
        code, ins, _, _, destination, entry = W.build(manifest, group)
        source = destination / f"function-{entry:08x}.c"
        text = source.read_text()
        symbol = re.search(r"void\s+(\w+)\(void\)", text).group(1)
        shutil.copyfile(source, GENERATED / source.name)
        bodies.append((entry, symbol, text))
        functions.append({"name": name, "entry": hex(entry), "size": len(code[entry]),
                          "original_sha256": hashlib.sha256(code[entry]).hexdigest(),
                          "generated_sha256": hashlib.sha256(source.read_bytes()).hexdigest()})
        for index, expected in zip(indices, golden):
            vector, original, case = W.vector_and_oracle(group + "-v1" if group == "index" else "gettop-v1",
                                                        index, code, ins)
            if "error" in original or original["state"][0] != expected:
                raise ValueError("Original oracle disagrees with prior golden fixture.")
            if group == "gettop" and R.contract_errors(
                    {**original, "executed": original["trace"]}, case, vector):
                raise ValueError("Prior gettop independent contract failed.")
            if group == "index" and S.index_return(case) != expected:
                raise ValueError("Prior index independent contract failed.")
            for opt in ("O0", "O2"):
                actual = S.native(destination / binary_name(opt), vector, entry, extra_words=4)
                if W.compare("index-v1" if group == "index" else "gettop-v1", actual, original, vector, case):
                    raise ValueError("Existing generated-native/original-x86 comparison failed.")
            rows.append({"name": name + "/" + case["label"], "entry": entry,
                         "indexed": int(group == "index"), "index": case.get("index", 0) & 0xFFFFFFFF,
                         "state": case.get("state", 0x14000), "top": case["top"], "base": case["base"],
                         "initial": vector[0], "expected": original["state"][:8],
                         "flags": vector[1], "cw": vector[2]})
    shutil.copyfile(destination / "globals.c", GENERATED / "globals.c")
    header = '#include "recomp_types.h"\n' + "\n".join(f"void {symbol}(void);" for _, symbol, _ in bodies)
    (GENERATED / "recomp_funcs.h").write_text(header + "\n")
    # The same upstream dispatcher used by existing Linux validation builds.
    _, backend = S.load_backend()
    batch = object.__new__(backend.BatchTranslator)
    batch._write_dispatch_table(sorted(bodies), GENERATED / "dispatch.c", "recomp_funcs.h")
    build_id = hashlib.sha256(json.dumps(functions + rows, sort_keys=True).encode()).hexdigest()[:12]
    lines = ['#include <stdint.h>', f'#define SMOKE_BUILD_ID "{build_id}"',
             f'#define SMOKE_RETURN 0x{W.V.STOP:x}u',
             '#define SMOKE_CODE_LO 0x006aee30u', '#define SMOKE_CODE_HI 0x006aef33u',
             'struct smoke_case { const char *name; uint32_t entry,indexed,index,state,top,base;',
             'uint32_t initial[8],expected[8],flags,cw; };',
             'static const struct smoke_case smoke_cases[]={']
    for r in rows:
        fields = ','.join(f'0x{r[k]:x}u' for k in ('entry', 'indexed', 'index', 'state', 'top', 'base'))
        regs = ','.join('{' + ','.join(f'0x{x:x}u' for x in r[k]) + '}' for k in ('initial', 'expected'))
        lines.append('{' + json.dumps(r['name']) + ',' + fields + ',' + regs + f',0x{r["flags"]:x}u,0x{r["cw"]:x}u' + '},')
    (GENERATED / "smoke_cases.h").write_text('\n'.join(lines + ['};', '']))
    report = {"build_id": build_id, "functions": functions, "cases": rows,
              "existing_native_oracle_comparisons": 12, "hardware_executed": False,
              "sh2_revision": S.PIN, "decomp_revision": R.MAP_REVISION,
              "runtime_sha256": W.V.digest(S.XR / "templates/runtime/recomp_types.h")}
    (BUILD / "preparation.json").write_text(json.dumps(report, indent=2) + '\n')
    # Execute the identical console fixture with the generated C on installed Linux
    # toolchains. This is a preflight, never evidence of Horizon execution.
    report['diagnostic_preflight'] = []
    for target in ('native', 'aarch64'):
        compiler, cflags, ldflags, runner = target_settings(target)
        binary = BUILD / ('diagnostic-' + target)
        command = [compiler, '-std=c11', *cflags, '-O2', '-fwrapv', '-fno-strict-aliasing',
                   '-DRECOMP_ABI_CHECK', '-Werror=implicit-function-declaration',
                   '-I', str(GENERATED), '-I', str(S.XR / 'templates/runtime'),
                   str(W.V.ROOT / 'diagnostics/switch_smoke/main.c'),
                   *[str(GENERATED / name) for name in (
                       'function-006aef20.c', 'function-006aee30.c', 'globals.c', 'dispatch.c')],
                   *ldflags, '-lm', '-o', str(binary)]
        with (BUILD / ('compile-' + target + '.log')).open('w') as log:
            subprocess.run(command, cwd=BUILD, stdout=log, stderr=subprocess.STDOUT, check=True)
        result = subprocess.run([*map(str, runner), str(binary)], capture_output=True, text=True, timeout=10)
        (BUILD / ('run-' + target + '.log')).write_text(result.stdout + result.stderr)
        if result.returncode or 'PASS: 6 passed, 0 failed' not in result.stdout:
            raise ValueError('Compiled diagnostic preflight failed: ' + target)
        report['diagnostic_preflight'].append({'target': target, 'passed': 6, 'failed': 0})
    report['generated_hashes'] = {p.name: W.V.digest(p) for p in GENERATED.iterdir() if p.is_file()}
    (BUILD / 'preparation.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f'Prepared {len(functions)} original SH2-generated functions, build {build_id}; '
          '12 prior differential checks and 6 diagnostic cases per Linux target passed.')


def verify_nro():
    """Validate packaging metadata, not hardware execution."""
    path = BUILD / 'psychonauts-nx.nro'
    data = path.read_bytes()
    if len(data) < 0x80 or data[0x10:0x14] != b'NRO0':
        raise ValueError('Missing NRO header.')
    size = struct.unpack_from('<I', data, 0x18)[0]
    if not 0x80 <= size <= len(data) - 0x38 or data[size:size+4] != b'ASET':
        raise ValueError('Missing NRO asset header.')
    for offset in (0x20, 0x28, 0x30):
        start, length = struct.unpack_from('<II', data, offset)
        if start + length > size:
            raise ValueError('NRO segment exceeds image.')
    nacp_offset, nacp_size = struct.unpack_from('<QQ', data, size + 0x18)
    start = size + nacp_offset
    if nacp_size != 0x4000 or start + nacp_size > len(data):
        raise ValueError('Invalid embedded NACP.')
    title = data[start:start+0x200].split(b'\0')[0].decode('utf-8')
    if title != 'Psychonauts-NX CPU Test':
        raise ValueError('Wrong Homebrew Menu title.')
    elf = (BUILD / 'psychonauts_smoke.elf').read_bytes()
    if elf[:6] != b'\x7fELF\x02\x01' or struct.unpack_from('<H', elf, 18)[0] != 183:
        raise ValueError('Expected little-endian AArch64 ELF64.')
    preparation = json.loads((BUILD / 'preparation.json').read_text())
    for name, digest in preparation['generated_hashes'].items():
        if W.V.digest(GENERATED / name) != digest:
            raise ValueError('Prepared generated sources changed during build.')
    if W.V.digest(S.XR / 'templates/runtime/recomp_types.h') != preparation['runtime_sha256']:
        raise ValueError('Runtime header changed during build.')
    report = {'path': str(path.relative_to(W.V.ROOT)), 'bytes': len(data),
              'sha256': hashlib.sha256(data).hexdigest(), 'format': 'NRO0',
              'embedded_nacp_title': title, 'elf_machine': 'AArch64',
              'generated_sources_unchanged': True, 'build_id': preparation['build_id'],
              'hardware_executed': False}
    (BUILD / 'artifact.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f'Packaged {path.relative_to(W.V.ROOT)} ({len(data)} bytes); hardware execution unverified.')


if __name__ == '__main__':
    try:
        if sys.argv[1:] == ['--verify-nro']:
            verify_nro()
        elif not sys.argv[1:]:
            prepare()
        else:
            raise ValueError('Only --verify-nro is supported.')
    except Exception:
        import traceback
        BUILD.mkdir(parents=True, exist_ok=True)
        (BUILD / 'prepare-error.txt').write_text(traceback.format_exc())
        print('Preparation failed; private details in build/switch-smoke/prepare-error.txt.', file=sys.stderr)
        sys.exit(1)
