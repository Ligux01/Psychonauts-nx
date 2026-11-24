#!/usr/bin/env python3
"""Measure 32-bit VC90 strtod: result bits, end pointer and errno."""

import hashlib
import json
from pathlib import Path
import random
import shutil
import subprocess
import sys

from capture_crt_sscanf import GCC, SUPPORT, literal, wsl

DLL = (r"C:\Windows\WinSxS\x86_microsoft.vc90.crt_1fc8b3b9a1e18e3b_"
       r"9.0.30729.9635_none_508ff82ebcbafee0\msvcr90.dll")

INPUTS = [
    "", " ", "\t\n\v\f\r 1.5rest", "+", "-", ".", " .x", "-x", "   -",
    "1", "-0", "-0.00", "-0e99", "+0.25", ".5", "5.", "1.5,2", "1,000",
    "42suffix", "  42 ", "007", "0x10", "0x1p3", "-0x1p-2",
    "inf", "-INF", "infinity", "NaN", "nan(foo)", "1.#INF", "-1.#IND",
    "1e3", "1E-3", "1d3", "1D-3", "1e", "1e+", "1e-", "1e x",
    "1e+5tail", "1e-5tail", ".e1", "1.2.3", "1 2", "1+2", "\xa01",
    "0.1", "3.141592653589793", "9007199254740993", "18446744073709551615",
    "1e308", "1.7976931348623157e308", "1.7976931348623159e308", "1e309", "-1e309",
    "1e-308", "2.2250738585072014e-308", "2.225073858507201e-308",
    "4.9406564584124654e-324", "2.4703282292062327e-324", "1e-325", "-1e-400",
    "0e99999999999", "1e99999999999", "1e-99999999999", "0." + "0" * 500 + "1",
    "1.00000000000000011102230246251565404236316680908203125",
    "1e 2", "1e+ 2", "1e01", "1 d2", "1d", "1q3", "1+3",
    "-1e-325", "-5e-324", "1.000000000000000111022303", "1.000000000000000111022304",
    "0." + "0" * 5201 + "1e5201", "0." + "0" * 5201 + "1e999999",
    "1" + "0" * 5201 + "e-5202",
    "9" * 80 + "e-80",
]
rng = random.Random(90)
INPUTS += [f"{rng.randrange(10**17)}e{rng.randrange(-32, 16)}" for _ in range(200)]
for low, high in ((-390, -315), (-325, 300), (270, 310)):
    INPUTS += [
        f"{rng.randrange(10**rng.randrange(1, 42))}e{rng.randrange(low, high)}"
        for _ in range(300)
    ]

SOURCE = r"""
#include <windows.h>
typedef double (__cdecl *convert)(const char *, char **);
typedef int *(__cdecl *error_slot)(void);

static const char *const inputs[] = {INPUT_LIST};
static char output[35];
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
    convert strtod_dll = (convert)GetProcAddress(crt, "strtod");
    error_slot errno_dll = (error_slot)GetProcAddress(crt, "_errno");
    if (!strtod_dll || !errno_dll)
        ExitProcess(94);
    int *err = errno_dll();
    HANDLE stdout_handle = GetStdHandle(STD_OUTPUT_HANDLE);

    for (unsigned i = 0; i < sizeof inputs / sizeof *inputs; i++) {
        char *end = NULL;
        *err = 0;
        union {double number; unsigned words[2];} value = {.number = strtod_dll(inputs[i], &end)};
        cursor = output;
        hex(value.words[1]);
        hex(value.words[0]);
        *cursor++ = ' ';
        hex((unsigned)(end - inputs[i]));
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
    (out / "stdout.txt").write_text(done.stdout)
    rows = []
    for data, line in zip(inputs, done.stdout.splitlines(), strict=True):
        bits, end, error = line.split()
        rows.append(dict(input=data.hex(), bits=bits, end=int(end, 16), errno=int(error, 16)))
    win_dll = Path("/mnt/c", *DLL[3:].split("\\"))
    result = dict(function="strtod", dll="msvcr90.dll", version="9.0.30729.9635",
                  dll_sha256=hashlib.sha256(win_dll.read_bytes()).hexdigest(),
                  probe_sha256=hashlib.sha256((out / "probe.exe").read_bytes()).hexdigest(),
                  rows=rows)
    (out / "reference.json").write_text(json.dumps(result, indent=2) + "\n")
    print(len(rows), "strtod rows")


if __name__ == "__main__":
    main()
