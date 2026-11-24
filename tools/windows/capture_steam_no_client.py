#!/usr/bin/env python3
"""Capture what the game's own steam_api.dll does when the Steam client is not available.

Usage (repository root, WSL with the Windows host tools the CRT captures use):
    python3 tools/windows/capture_steam_no_client.py build/NEW-FOLDER

The game calls SteamAPI_Init once at start-up (the port answers as the DLL does when no Steam
client can be loaded: FALSE) and then SteamAPI_RunCallbacks once per frame whatever Init
returned. A small 32-bit program loads game/steam_api.dll and, in that order:

    SteamAPI_Init                       result, GetLastError, whether steamclient.dll is loaded
    SteamAPI_RegisterCallback           on a 12-byte callback object whose three virtual
                                        functions count their calls; its flags byte and id after
    SteamAPI_RunCallbacks, three times  GetLastError (set to 0x5A5A5A5A before), EAX, ECX, EDX,
                                        and how many callback functions ran
    SteamAPI_UnregisterCallback         the callback object's flags byte after
    Register, Shutdown, Unregister     the same game shutdown order, with no client

It writes NEW-FOLDER/reference.json. Nothing of the game runs except its Steam library.
"""

import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from capture_crt_sscanf import GCC, SUPPORT, wsl

ROOT = Path(__file__).resolve().parents[2]

SOURCE = r"""
#include <windows.h>
typedef int (__cdecl *init_fn)(void);
typedef void (__cdecl *run_fn)(void);
typedef void (__cdecl *register_fn)(void *, int);
typedef void (__cdecl *unregister_fn)(void *);

static unsigned calls;
static void __attribute__((thiscall)) run1(void *self, void *param) { (void)self; (void)param; calls++; }
static void __attribute__((thiscall)) run2(void *self, void *param, int failure, unsigned long long call)
{ (void)self; (void)param; (void)failure; (void)call; calls++; }
static int __attribute__((thiscall)) size(void *self) { (void)self; calls++; return 4; }
static void *table[3] = {(void *)run1, (void *)run2, (void *)size};
static struct { void **vtable; unsigned char flags, pad[3]; int id; } callback = {table, 0, {0, 0, 0}, 0};
static unsigned record[32];
static unsigned used;

void probe_entry(void)
{
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    HMODULE steam = LoadLibraryA(DLL_PATH);
    if (!steam)
        ExitProcess(93);
    init_fn init = (init_fn)GetProcAddress(steam, "SteamAPI_Init");
    run_fn run = (run_fn)GetProcAddress(steam, "SteamAPI_RunCallbacks");
    register_fn reg = (register_fn)GetProcAddress(steam, "SteamAPI_RegisterCallback");
    unregister_fn unreg = (unregister_fn)GetProcAddress(steam, "SteamAPI_UnregisterCallback");
    run_fn shutdown = (run_fn)GetProcAddress(steam, "SteamAPI_Shutdown");
    if (!init || !run || !reg || !unreg || !shutdown)
        ExitProcess(94);
    SetLastError(0x5a5a5a5au);
    record[used++] = (unsigned)init();
    record[used++] = GetLastError();
    record[used++] = GetModuleHandleA("steamclient.dll") != NULL;
    reg(&callback, 1001);
    record[used++] = callback.flags;
    record[used++] = (unsigned)callback.id;
    for (unsigned i = 0; i < 3; i++) {
        unsigned a, c, d;
        SetLastError(0x5a5a5a5au);
        __asm__ volatile("call *%3" : "=a"(a), "=c"(c), "=d"(d) : "r"(run) : "memory");
        record[used++] = GetLastError();
        record[used++] = a;
        record[used++] = c;
        record[used++] = d;
        record[used++] = calls;
    }
    unreg(&callback);
    record[used++] = callback.flags;
    reg(&callback, 1001);
    unsigned shutdown_eax;
    SetLastError(0x5a5a5a5au);
    __asm__ volatile("call *%1" : "=a"(shutdown_eax) : "r"(shutdown) : "ecx", "edx", "memory");
    record[used++] = shutdown_eax;
    record[used++] = GetLastError();
    record[used++] = calls;
    record[used++] = GetModuleHandleA("steamclient.dll") != NULL;
    SetLastError(0x5a5a5a5au);
    unreg(&callback);
    record[used++] = GetLastError();
    record[used++] = callback.flags;
    record[used++] = (unsigned)callback.id;
    DWORD written;
    if (!WriteFile(out, record, 4 * used, &written, NULL) || written != 4 * used)
        ExitProcess(95);
    ExitProcess(0);
}
"""


def windows_path(path):
    return "\\\\wsl.localhost\\Ubuntu" + str(path).replace("/", "\\")


def main():
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True)
    dll = ROOT / "game/steam_api.dll"
    (out / "probe.c").write_text(SOURCE.replace("DLL_PATH", json.dumps(windows_path(dll))))
    commands = [
        [GCC, "-m32", "-O1", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
         "-c", wsl(out / "probe.c"), "-o", wsl(out / "probe.o")],
        ["ld", "-mi386pe", "--entry", "_probe_entry", "--subsystem", "console",
         "--image-base", "0x10000000", "-o", str(out / "probe.exe"),
         str(out / "probe.o"), str(SUPPORT / "kernel32.a")],
    ]
    for command in commands:
        done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        if done.returncode:
            raise SystemExit("%s\n%s%s" % (" ".join(map(str, command)), done.stdout, done.stderr))
    done = subprocess.run([str(out / "probe.exe")], stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
    if done.returncode:
        raise SystemExit("probe exited %d" % done.returncode)
    words = struct.unpack("<%dI" % (len(done.stdout) // 4), done.stdout)
    if len(words) != 28:
        raise SystemExit("unexpected probe output: %d words" % len(words))
    runs = [dict(zip(("last_error", "eax", "ecx", "edx", "callback_calls"), ("0x%08X" % w for w in words[5 + 5 * i:10 + 5 * i])))
            for i in range(3)]
    result = dict(
        dll="game/steam_api.dll", dll_sha256=hashlib.sha256(dll.read_bytes()).hexdigest(),
        init=dict(result=words[0], last_error=words[1], steamclient_loaded=bool(words[2])),
        register_callback=dict(flags_after="0x%02X" % words[3], id_after=words[4]),
        run_callbacks=runs,
        unregister_callback=dict(flags_after="0x%02X" % words[20]),
        shutdown=dict(eax="0x%08X" % words[21], last_error="0x%08X" % words[22],
                      callback_calls=words[23], steamclient_loaded=bool(words[24])),
        unregister_after_shutdown=dict(last_error="0x%08X" % words[25], flags_after="0x%02X" % words[26],
                                       id_after=words[27]),
        note="last_error is set to 0x5A5A5A5A before each RunCallbacks and each shutdown probe call; "
             "callback_calls counts calls of the callback object's virtual functions so far")
    (out / "reference.json").write_text(json.dumps(result, indent=1) + "\n")
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
