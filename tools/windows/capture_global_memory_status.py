#!/usr/bin/env python3
"""Capture GlobalMemoryStatus beside GlobalMemoryStatusEx in a 32-bit process whose image is not
large-address-aware (Psychonauts.exe is not).

Usage (repository root, WSL with the Windows host tools the CRT captures use):
    python3 tools/windows/capture_global_memory_status.py build/NEW-FOLDER

Writes NEW-FOLDER/reference.json: per run, the eight MEMORYSTATUS words (dwLength preset to 32,
the rest to 0xA5A5A5A5), GetLastError after the call (preset to 0x5A5A5A5A), and the
MEMORYSTATUSEX values the clamped ones come from.
"""

import json
from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from capture_crt_sscanf import GCC, SUPPORT, wsl

SOURCE = r"""
#include <windows.h>
static unsigned record[26];
void probe_entry(void)
{
    typedef void (__stdcall *gms_fn)(void *);
    typedef int (__stdcall *gmsx_fn)(void *);
    HMODULE kernel = GetModuleHandleA("kernel32.dll");
    gms_fn gms = (gms_fn)GetProcAddress(kernel, "GlobalMemoryStatus");
    gmsx_fn gmsx = (gmsx_fn)GetProcAddress(kernel, "GlobalMemoryStatusEx");
    if (!gms || !gmsx)
        ExitProcess(93);
    unsigned status[8], extended[16];
    for (unsigned i = 0; i < 8; i++)
        status[i] = 0xa5a5a5a5u;
    status[0] = 32;
    SetLastError(0x5a5a5a5au);
    gms(status);
    for (unsigned i = 0; i < 8; i++)
        record[i] = status[i];
    record[8] = GetLastError();
    for (unsigned i = 0; i < 16; i++)
        extended[i] = 0;
    extended[0] = 64;
    record[9] = (unsigned)gmsx(extended);
    for (unsigned i = 0; i < 16; i++)
        record[10 + i] = extended[i];
    DWORD written;
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), record, sizeof record, &written, NULL) || written != sizeof record)
        ExitProcess(95);
    ExitProcess(0);
}
"""

FIELDS = ("dwLength", "dwMemoryLoad", "dwTotalPhys", "dwAvailPhys", "dwTotalPageFile", "dwAvailPageFile",
          "dwTotalVirtual", "dwAvailVirtual")
EXTENDED = ("ullTotalPhys", "ullAvailPhys", "ullTotalPageFile", "ullAvailPageFile", "ullTotalVirtual", "ullAvailVirtual")


def main():
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True)
    (out / "probe.c").write_text(SOURCE)
    for command in (
            [GCC, "-m32", "-O1", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
             "-c", wsl(out / "probe.c"), "-o", wsl(out / "probe.o")],
            ["ld", "-mi386pe", "--entry", "_probe_entry", "--subsystem", "console", "--image-base", "0x10000000",
             "-o", str(out / "probe.exe"), str(out / "probe.o"), str(SUPPORT / "kernel32.a")]):
        done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        if done.returncode:
            raise SystemExit("%s\n%s%s" % (" ".join(map(str, command)), done.stdout, done.stderr))
    runs = []
    for _ in range(3):
        done = subprocess.run([str(out / "probe.exe")], stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
        if done.returncode or len(done.stdout) != 104:
            raise SystemExit("probe failed: exit %d, %d bytes" % (done.returncode, len(done.stdout)))
        words = struct.unpack("<26I", done.stdout)
        status = {name: "0x%08X" % value for name, value in zip(FIELDS, words[:8])}
        ex = {name: "0x%X" % (words[12 + 2 * i] | words[13 + 2 * i] << 32) for i, name in enumerate(EXTENDED)}
        ex["dwMemoryLoad"] = words[11]
        runs.append(dict(status=status, last_error="0x%08X" % words[8], ex_result=words[9], ex=ex))
    result = dict(large_address_aware=False, runs=runs,
                  note="dwLength preset to 32 and the other words to 0xA5A5A5A5; last error preset to 0x5A5A5A5A")
    (out / "reference.json").write_text(json.dumps(result, indent=1) + "\n")
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
