"""Measure DirectInput keyboard and mouse calls made while the window is in the foreground.

Run with a native Windows Python from the repository root; prints JSON to stdout:

    python.exe tools\\windows\\capture_dinput_foreground.py > manifests\\windows\\dinput_foreground_reference.json

The devices are set up as the game sets up its own: the system keyboard with the standard
keyboard format, non-exclusive and foreground (cooperative level 6); the system mouse with
the standard mouse format, exclusive and foreground (level 5), buffer size 16. A window is
shown for a moment and the mouse is held exclusively for a fraction of a second. Keep
hands off the keyboard and mouse while it runs: the device data is recorded too.
"""
import ctypes as C
import json
import os
import sys


def main():
    if os.name != "nt":
        raise SystemExit("Run with a native Windows Python.")
    from ctypes import wintypes as W
    user = C.WinDLL("user32", use_last_error=True)
    kernel = C.WinDLL("kernel32", use_last_error=True)
    dinput = C.WinDLL("dinput8")
    pointer = C.sizeof(C.c_void_p)

    class GUID(C.Structure):
        _fields_ = [("a", C.c_uint32), ("b", C.c_uint16), ("c", C.c_uint16), ("d", C.c_ubyte * 8)]

    def guid(text):
        parts = text.split("-")
        tail = bytes.fromhex(parts[3] + parts[4])
        return GUID(int(parts[0], 16), int(parts[1], 16), int(parts[2], 16), (C.c_ubyte * 8)(*tail))

    class ObjectFormat(C.Structure):
        _fields_ = [("guid", C.POINTER(GUID)), ("offset", C.c_uint32), ("type", C.c_uint32), ("flags", C.c_uint32)]

    class DataFormat(C.Structure):
        _fields_ = [("size", C.c_uint32), ("object_size", C.c_uint32), ("flags", C.c_uint32), ("data_size", C.c_uint32),
                    ("count", C.c_uint32), ("objects", C.POINTER(ObjectFormat))]

    class PropertyDword(C.Structure):
        _fields_ = [("size", C.c_uint32), ("header_size", C.c_uint32), ("object", C.c_uint32), ("how", C.c_uint32),
                    ("data", C.c_uint32)]

    def method(obj, slot, *argument_types):
        table = C.cast(obj, C.POINTER(C.c_void_p))[0]
        address = C.cast(table, C.POINTER(C.c_void_p))[slot]
        return C.WINFUNCTYPE(C.c_int32, C.c_void_p, *argument_types)(address)

    def hresult(value):
        return "%08X" % (value & 0xFFFFFFFF)

    key_guid = guid("55728220-d33c-11cf-bfc7-444553540000")
    axis_guids = [guid("a36d02e%d-c9f3-11cf-bfc7-444553540000" % i) for i in range(3)]
    keyboard_objects = (ObjectFormat * 256)()
    for i in range(256):
        keyboard_objects[i] = ObjectFormat(C.pointer(key_guid), i, (0x8000000C + (i << 8)) & 0xFFFFFFFF, 0)
    keyboard_format = DataFormat(C.sizeof(DataFormat), C.sizeof(ObjectFormat), 2, 256, 256, keyboard_objects)
    mouse_objects = (ObjectFormat * 7)()
    for i in range(7):
        if i < 3:
            mouse_objects[i] = ObjectFormat(C.pointer(axis_guids[i]), 4 * i, 0x00FFFF03 | (0x80000000 if i == 2 else 0), 0)
        else:
            mouse_objects[i] = ObjectFormat(None, i + 9, 0x00FFFF0C | (0x80000000 if i >= 5 else 0), 0)
    mouse_format = DataFormat(C.sizeof(DataFormat), C.sizeof(ObjectFormat), 2, 16, 7, mouse_objects)

    kernel.GetModuleHandleW.argtypes = [W.LPCWSTR]
    kernel.GetModuleHandleW.restype = W.HMODULE
    user.CreateWindowExW.argtypes = [W.DWORD, C.c_wchar_p, C.c_wchar_p, W.DWORD, C.c_int, C.c_int, C.c_int, C.c_int,
                                     W.HWND, W.HMENU, W.HINSTANCE, C.c_void_p]
    user.CreateWindowExW.restype = W.HWND
    user.ShowWindow.argtypes = [W.HWND, C.c_int]
    user.DestroyWindow.argtypes = [W.HWND]
    user.GetForegroundWindow.restype = W.HWND
    instance = kernel.GetModuleHandleW(None)
    window = user.CreateWindowExW(0, "STATIC", "Psychonauts-NX input reference", 0x00C00000, 0, 0, 640, 480,
                                  None, None, instance, None)
    if not window:
        raise C.WinError(C.get_last_error())
    result = dict(source="dinput8 measured through ctypes with a shown top-level window", pointer_bits=pointer * 8)
    try:
        user.ShowWindow(window, 10)
        result["window_is_foreground"] = user.GetForegroundWindow() == window
        factory = C.c_void_p()
        iid = guid("bf798030-483a-4da2-aa99-5d64ed369700")
        dinput.DirectInput8Create.argtypes = [W.HINSTANCE, C.c_uint32, C.POINTER(GUID), C.POINTER(C.c_void_p), C.c_void_p]
        dinput.DirectInput8Create.restype = C.c_int32
        result["factory"] = hresult(dinput.DirectInput8Create(instance, 0x800, C.byref(iid), C.byref(factory), None))

        def device(system_guid, data_format, level, buffered):
            rows = {}
            dev = C.c_void_p()
            system = guid(system_guid)
            rows["create"] = hresult(method(factory, 3, C.POINTER(GUID), C.POINTER(C.c_void_p), C.c_void_p)(
                factory, C.byref(system), C.byref(dev), None))
            rows["format"] = hresult(method(dev, 11, C.POINTER(DataFormat))(dev, C.byref(data_format)))
            rows["cooperative"] = hresult(method(dev, 13, W.HWND, C.c_uint32)(dev, window, level))
            if buffered:
                prop = PropertyDword(C.sizeof(PropertyDword), 16, 0, 0, 16)
                rows["buffer_size"] = hresult(method(dev, 6, C.c_void_p, C.POINTER(PropertyDword))(dev, 1, C.byref(prop)))
            state = (C.c_ubyte * data_format.data_size)()
            get_state = method(dev, 9, C.c_uint32, C.c_void_p)
            rows["state_before_acquire"] = hresult(get_state(dev, data_format.data_size, state))
            rows["poll_before_acquire"] = hresult(method(dev, 25)(dev))
            if buffered:
                early_count = C.c_uint32(16)
                early_events = (C.c_ubyte * (16 * 32))()
                rows["data_before_acquire"] = hresult(method(dev, 10, C.c_uint32, C.c_void_p, C.POINTER(C.c_uint32), C.c_uint32)(
                    dev, 16 + pointer, early_events, C.byref(early_count), 0))
                rows["data_count_before_acquire"] = early_count.value
            rows["unacquire_before_acquire"] = hresult(method(dev, 8)(dev))
            rows["acquire"] = hresult(method(dev, 7)(dev))
            rows["acquire_again"] = hresult(method(dev, 7)(dev))
            for i in range(len(state)):
                state[i] = 0xA5
            rows["state"] = hresult(get_state(dev, data_format.data_size, state))
            rows["state_bytes"] = bytes(state).hex()
            rows["state_again"] = hresult(get_state(dev, data_format.data_size, state))
            rows["state_wrong_size"] = hresult(get_state(dev, data_format.data_size - 1, state))
            rows["poll"] = hresult(method(dev, 25)(dev))
            if buffered:
                count = C.c_uint32(16)
                events = (C.c_ubyte * (16 * 32))()
                # DIDEVICEOBJECTDATA is 16 bytes plus one pointer.
                rows["data"] = hresult(method(dev, 10, C.c_uint32, C.c_void_p, C.POINTER(C.c_uint32), C.c_uint32)(
                    dev, 16 + pointer, events, C.byref(count), 0))
                rows["data_count"] = count.value
            rows["unacquire"] = hresult(method(dev, 8)(dev))
            rows["unacquire_again"] = hresult(method(dev, 8)(dev))
            rows["state_after_unacquire"] = hresult(get_state(dev, data_format.data_size, state))
            rows["release"] = method(dev, 2)(dev)
            return rows

        result["keyboard"] = device("6f1d2b61-d5a0-11cf-bfc7-444553540000", keyboard_format, 6, False)
        result["mouse"] = device("6f1d2b60-d5a0-11cf-bfc7-444553540000", mouse_format, 5, True)
        result["factory_release"] = method(factory, 2)(factory)
    finally:
        user.DestroyWindow(window)
    version = sys.getwindowsversion()
    result["windows"] = "%d.%d.%d" % (version.major, version.minor, version.build)
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
