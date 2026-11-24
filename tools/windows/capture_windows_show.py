"""Measure what user32 sends a window like the game's when it is shown and pumped.

Run with a native Windows Python from the repository root; prints JSON to stdout:

    python.exe tools\\windows\\capture_windows_show.py > manifests\\windows\\user32_show_window_reference.json

The window is created as the game creates its own (class style CS_CLASSDC, window style
WS_CAPTION, 640x480 at 0,0, child of nothing but with the desktop as owner argument) with a
window procedure that passes everything to DefWindowProcA, as the game's does for all of
these messages. The sequence is the game's main routine:

    ShowWindow(hwnd, SW_SHOWDEFAULT); UpdateWindow(hwnd);
    then PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE) / TranslateMessage / DispatchMessageA
    until the queue is empty, a few rounds.

Every call of the window procedure is recorded with its phase, message, wParam, lParam (or
the structure it points to) and DefWindowProcA's result, and so is what each API call
returned. A window is visible on the desktop for a moment while this runs.
"""
import ctypes as C
import json
import os
import sys
import time


def main():
    if os.name != "nt":
        raise SystemExit("Run with a native Windows Python.")
    from ctypes import wintypes as W
    user = C.WinDLL("user32", use_last_error=True)
    kernel = C.WinDLL("kernel32", use_last_error=True)
    PROC = C.WINFUNCTYPE(C.c_ssize_t, W.HWND, W.UINT, W.WPARAM, W.LPARAM)

    class WC(C.Structure):
        _fields_ = [("size", W.UINT), ("style", W.UINT), ("proc", PROC), ("cls_extra", C.c_int), ("win_extra", C.c_int),
                    ("instance", W.HINSTANCE), ("icon", W.HICON), ("cursor", W.HANDLE), ("brush", W.HBRUSH),
                    ("menu", C.c_char_p), ("name", C.c_char_p), ("small", W.HICON)]

    class WINDOWPOS(C.Structure):
        _fields_ = [("hwnd", W.HWND), ("after", W.HWND), ("x", C.c_int), ("y", C.c_int), ("cx", C.c_int), ("cy", C.c_int),
                    ("flags", W.UINT)]

    class MSG(C.Structure):
        _fields_ = [("hwnd", W.HWND), ("message", W.UINT), ("wParam", W.WPARAM), ("lParam", W.LPARAM), ("time", W.DWORD),
                    ("pt", W.POINT)]

    kernel.GetModuleHandleW.argtypes = [W.LPCWSTR]
    kernel.GetModuleHandleW.restype = W.HMODULE
    user.DefWindowProcA.argtypes = [W.HWND, W.UINT, W.WPARAM, W.LPARAM]
    user.DefWindowProcA.restype = C.c_ssize_t
    user.RegisterClassExA.argtypes = [C.POINTER(WC)]
    user.RegisterClassExA.restype = W.ATOM
    user.UnregisterClassA.argtypes = [C.c_char_p, W.HINSTANCE]
    user.CreateWindowExA.argtypes = [W.DWORD, C.c_char_p, C.c_char_p, W.DWORD, C.c_int, C.c_int, C.c_int, C.c_int,
                                     W.HWND, W.HMENU, W.HINSTANCE, C.c_void_p]
    user.CreateWindowExA.restype = W.HWND
    user.DestroyWindow.argtypes = [W.HWND]
    user.GetDesktopWindow.restype = W.HWND
    user.ShowWindow.argtypes = [W.HWND, C.c_int]
    user.ShowWindow.restype = W.BOOL
    user.UpdateWindow.argtypes = [W.HWND]
    user.UpdateWindow.restype = W.BOOL
    user.PeekMessageA.argtypes = [C.POINTER(MSG), W.HWND, W.UINT, W.UINT, W.UINT]
    user.PeekMessageA.restype = W.BOOL
    user.TranslateMessage.argtypes = [C.POINTER(MSG)]
    user.TranslateMessage.restype = W.BOOL
    user.DispatchMessageA.argtypes = [C.POINTER(MSG)]
    user.DispatchMessageA.restype = C.c_ssize_t
    user.GetForegroundWindow.restype = W.HWND
    user.GetActiveWindow.restype = W.HWND
    user.GetFocus.restype = W.HWND
    user.IsWindowVisible.argtypes = [W.HWND]

    instance = kernel.GetModuleHandleW(None)
    rows = []
    state = dict(phase="create", hwnd=None)

    def window_name(value):
        """Handles differ from run to run: name the ones that matter."""
        if not value:
            return 0
        return "self" if value == state["hwnd"] else "other"

    def payload(message, wparam, lparam):
        if message in (0x46, 0x47) and lparam:  # WM_WINDOWPOSCHANGING / CHANGED
            p = C.cast(lparam, C.POINTER(WINDOWPOS)).contents
            return dict(hwnd=window_name(p.hwnd), after=window_name(p.after), x=p.x, y=p.y, cx=p.cx, cy=p.cy, flags=p.flags)
        if message == 0x24 and lparam:  # WM_GETMINMAXINFO
            return list(C.cast(lparam, C.POINTER(C.c_int32 * 10)).contents)
        if message == 0x83 and lparam:  # WM_NCCALCSIZE
            count = 12 if wparam else 4
            return list(C.cast(lparam, C.POINTER(C.c_int32 * count)).contents)
        return None

    pointer_messages = {0x46, 0x47, 0x24, 0x83, 0x81, 0x01, 0x0C, 0x0D}
    handle_wparams = {0x07, 0x08, 0x14, 0x85, 0x86}   # focus, erase background, non-client paint and activate
    handle_lparams = {0x06, 0x86, 0x1C}                # activate: the other window; activate app: thread id

    @PROC
    def procedure(hwnd, message, wparam, lparam):
        before = payload(message, wparam, lparam)
        result = user.DefWindowProcA(hwnd, message, wparam, lparam)
        rows.append(dict(
            phase=state["phase"], message=message,
            wparam=("handle" if wparam else 0) if message in handle_wparams else int(wparam),
            lparam=None if message in pointer_messages else
            (("value" if lparam else 0) if message in handle_lparams else int(lparam)),
            before=before, after=payload(message, wparam, lparam), result=int(result)))
        return result

    name = ("PsychonautsNXShow_%d" % os.getpid()).encode("ascii")
    wc = WC()
    wc.size = C.sizeof(WC)
    wc.style = 0x40
    wc.proc = procedure
    wc.instance = instance
    wc.name = name
    if not user.RegisterClassExA(C.byref(wc)):
        raise C.WinError(C.get_last_error())
    calls = []
    try:
        hwnd = user.CreateWindowExA(0, name, b"Psychonauts-NX reference", 0x00C00000, 0, 0, 640, 480,
                                    user.GetDesktopWindow(), None, instance, None)
        if not hwnd:
            raise C.WinError(C.get_last_error())
        state["hwnd"] = hwnd
        state["phase"] = "show"
        calls.append(dict(call="ShowWindow(hwnd, SW_SHOWDEFAULT)", result=int(user.ShowWindow(hwnd, 10))))
        calls.append(dict(call="after ShowWindow", visible=bool(user.IsWindowVisible(hwnd)),
                          foreground=window_name(user.GetForegroundWindow()), active=window_name(user.GetActiveWindow()),
                          focus=window_name(user.GetFocus())))
        state["phase"] = "update"
        calls.append(dict(call="UpdateWindow(hwnd)", result=int(user.UpdateWindow(hwnd))))
        message = MSG()
        for round_number in range(4):
            state["phase"] = "pump %d" % round_number
            retrieved = []
            while user.PeekMessageA(C.byref(message), None, 0, 0, 1):
                retrieved.append(dict(hwnd=window_name(message.hwnd), message=message.message, wparam=int(message.wParam),
                                      lparam=int(message.lParam)))
                translated = int(user.TranslateMessage(C.byref(message)))
                dispatched = int(user.DispatchMessageA(C.byref(message)))
                retrieved[-1].update(translated=translated, dispatched=dispatched)
                if len(retrieved) > 200:
                    break
            calls.append(dict(call="PeekMessageA loop %d" % round_number, retrieved=retrieved))
            time.sleep(0.05)
        state["phase"] = "second show"
        calls.append(dict(call="ShowWindow(hwnd, SW_SHOWDEFAULT) again", result=int(user.ShowWindow(hwnd, 10))))
        state["phase"] = "destroy"
        user.DestroyWindow(hwnd)
    finally:
        user.UnregisterClassA(name, instance)
    version = sys.getwindowsversion()
    print(json.dumps(dict(
        source="user32 measured through ctypes; window procedure forwards everything to DefWindowProcA",
        windows="%d.%d.%d" % (version.major, version.minor, version.build),
        pointer_bits=C.sizeof(C.c_void_p) * 8, calls=calls, window_procedure=rows), indent=1))


if __name__ == "__main__":
    main()
