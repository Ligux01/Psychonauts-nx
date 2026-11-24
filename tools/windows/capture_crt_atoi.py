#!/usr/bin/env python3
"""Measure 32-bit VC90 atoi: result and errno for each input.

Usage (repository root, WSL with the Windows host tools the other CRT captures use):
    python3 tools/windows/capture_crt_atoi.py build/NEW-FOLDER
Writes NEW-FOLDER/reference.json; copy it to manifests/windows/crt_atoi_windows_reference.json.
"""

import hashlib
import json
from pathlib import Path
import random
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from capture_crt_sscanf import GCC, SUPPORT, literal, wsl
from capture_crt_strtod import DLL

INPUTS = [
    "", " ", "0", "1", "-1", "+1", "42", "007", "  12", "\t\n\v\f\r 34", "12 34", "12abc", "abc", "-", "+", "--1", "+-1",
    "-+1", "1.9", "-1.9", "1e3", "0x10", " +7x", "- 1", "+ 1", "\xa012", "12\xa0",
    "2147483646", "2147483647", "2147483648", "2147483649", "-2147483647", "-2147483648", "-2147483649",
    "4294967295", "4294967296", "4294967297", "-4294967295", "-4294967296", "9999999999", "-9999999999",
    "99999999999999999999", "-99999999999999999999", "123456789012345678901234567890",
    "00000000000000000000000000000000000012", "1" + "0" * 40, "\x0012", "true", "false", "1,000", "1_000",
]
rng = random.Random(91)
INPUTS += [str(rng.randrange(-10**rng.randrange(1, 14), 10**rng.randrange(1, 14))) for _ in range(200)]
INPUTS += [" " * rng.randrange(4) + rng.choice(["", "+", "-"]) + str(rng.randrange(10**rng.randrange(1, 12))) +
           rng.choice(["", " ", "x", ".5", "e2"]) for _ in range(100)]

SOURCE = r"""
#include <windows.h>
typedef int (__cdecl *convert)(const char *);
typedef int *(__cdecl *error_slot)(void);

static const char *const inputs[] = {INPUT_LIST};
static char output[24];
static char *cursor;

static void hex(unsigned value)
{
    for (int shift = 28; shift >= 0; shift -= 4)
        *cursor++ = "0123456789abcdef"[(value >> shift) & 15];
}

void probe_entry(void)
{
    char path[1024];
    DWORD n = GetModuleFileNameA(NULL, path, sizeof path);
    if (!n || n >= sizeof path)
        ExitProcess(91);
    while (n && path[n - 1] != '\\')
        --n;
    const char manifest[] = "vc90.manifest";
    for (unsigned i = 0; i < sizeof manifest; i++)
        path[n + i] = manifest[i];

    ACTCTXA context = {0};
    context.cbSize = sizeof context;
    context.lpSource = path;
    HANDLE activation = CreateActCtxA(&context);
    ULONG_PTR cookie;
    if (activation == INVALID_HANDLE_VALUE || !ActivateActCtx(activation, &cookie))
        ExitProcess(92);

    HMODULE crt = LoadLibraryA(DLL_PATH);
    if (!crt)
        ExitProcess(93);
    convert atoi_dll = (convert)GetProcAddress(crt, "atoi");
    error_slot errno_dll = (error_slot)GetProcAddress(crt, "_errno");
    if (!atoi_dll || !errno_dll)
        ExitProcess(94);
    int *err = errno_dll();
    HANDLE stdout_handle = GetStdHandle(STD_OUTPUT_HANDLE);

    for (unsigned i = 0; i < sizeof inputs / sizeof *inputs; i++) {
        *err = 0;
        const unsigned value = (unsigned)atoi_dll(inputs[i]);
        cursor = output;
        hex(value);
        *cursor++ = ' ';
        hex((unsigned)*err);
        *cursor++ = '\n';
        DWORD written;
        if (!WriteFile(stdout_handle, output, cursor - output, &written, NULL) ||
            written != (DWORD)(cursor - output))
            ExitProcess(95);
    }
    ExitProcess(0);
}
"""


def main():
    out = Path(sys.argv[1]).resolve()
    out.mkdir()
    inputs = [item.encode("latin-1") for item in INPUTS]
    source = SOURCE.replace("INPUT_LIST", ",\n".join(map(literal, inputs)))
    source = source.replace("DLL_PATH", json.dumps(DLL))
    (out / "probe.c").write_text(source)
    shutil.copyfile(SUPPORT / "vc90.manifest", out / "vc90.manifest")
    commands = [
        [GCC, "-m32", "-O1", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
         "-c", wsl(out / "probe.c"), "-o", wsl(out / "probe.o")],
        ["ld", "-mi386pe", "--entry", "_probe_entry", "--subsystem", "console",
         "--image-base", "0x10000000", "-o", str(out / "probe.exe"),
         str(out / "probe.o"), str(SUPPORT / "kernel32.a")],
        [str(out / "probe.exe")],
    ]
    for command in commands:
        done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=120, check=True)
    rows = []
    for data, line in zip(inputs, done.stdout.splitlines(), strict=True):
        value, error = line.split()
        rows.append(dict(input=data.hex(), value=value, errno=int(error, 16)))
    win_dll = Path("/mnt/c", *DLL[3:].split("\\"))
    result = dict(function="atoi", dll="msvcr90.dll", version="9.0.30729.9635",
                  dll_sha256=hashlib.sha256(win_dll.read_bytes()).hexdigest(),
                  probe_sha256=hashlib.sha256((out / "probe.exe").read_bytes()).hexdigest(),
                  rows=rows)
    (out / "reference.json").write_text(json.dumps(result, indent=2) + "\n")
    print(len(rows), "atoi rows")


if __name__ == "__main__":
    main()
