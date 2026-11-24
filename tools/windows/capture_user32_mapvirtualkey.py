"""Measure user32 MapVirtualKeyExA for the US English keyboard layout (HKL 0x04090409).

Run with a native Windows Python from the repository root; prints JSON to stdout:

    python.exe tools\\windows\\capture_user32_mapvirtualkey.py > manifests\\windows\\user32_mapvirtualkey_us_reference.json

Uses only ctypes. If the US layout is not already loaded in the session it is loaded for
the measurement and unloaded again; the active layout is never changed.

For each map type 0 to 4 it records the result for codes 0 to 255, and every non-zero
result for codes 256 to 511 and for the extended scan codes 0xE000-0xE0FF and 0xE100-0xE1FF.
"""
import ctypes
import json
import os
import sys

US_LAYOUT = 0x04090409
KLF_NOTELLSHELL = 0x80


def main():
    if os.name != "nt":
        raise SystemExit("Run with a native Windows Python.")
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.GetKeyboardLayoutList.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)]
    user32.GetKeyboardLayoutList.restype = ctypes.c_int
    user32.LoadKeyboardLayoutW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint]
    user32.LoadKeyboardLayoutW.restype = ctypes.c_void_p
    user32.UnloadKeyboardLayout.argtypes = [ctypes.c_void_p]
    user32.MapVirtualKeyExA.argtypes = [ctypes.c_uint, ctypes.c_uint, ctypes.c_void_p]
    user32.MapVirtualKeyExA.restype = ctypes.c_uint

    count = user32.GetKeyboardLayoutList(0, None)
    layouts = (ctypes.c_void_p * count)()
    user32.GetKeyboardLayoutList(count, layouts)
    loaded_before = [(value or 0) & 0xFFFFFFFF for value in layouts]
    loaded_here = US_LAYOUT not in loaded_before
    if loaded_here:
        handle = user32.LoadKeyboardLayoutW("00000409", KLF_NOTELLSHELL)
        if (handle or 0) & 0xFFFFFFFF != US_LAYOUT:
            raise SystemExit("Could not load the US layout: got %r" % handle)
    try:
        map_types = {}
        for map_type in range(5):
            first = [user32.MapVirtualKeyExA(code, map_type, US_LAYOUT) for code in range(256)]
            other = {}
            for code in [*range(256, 512), *range(0xE000, 0xE100), *range(0xE100, 0xE200)]:
                value = user32.MapVirtualKeyExA(code, map_type, US_LAYOUT)
                if value:
                    other["0x%X" % code] = value
            map_types[str(map_type)] = dict(codes_0_to_255=first, other_nonzero=other)
    finally:
        if loaded_here:
            user32.UnloadKeyboardLayout(US_LAYOUT)
    version = sys.getwindowsversion()
    print(json.dumps(dict(
        source="user32!MapVirtualKeyExA measured through ctypes on Windows",
        layout="0x%08X" % US_LAYOUT,
        layout_loaded_for_measurement=loaded_here,
        windows="%d.%d.%d" % (version.major, version.minor, version.build),
        python_bits=ctypes.sizeof(ctypes.c_void_p) * 8,
        map_types=map_types), indent=1))


if __name__ == "__main__":
    main()
