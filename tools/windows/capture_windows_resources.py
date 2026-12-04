"""Read-only Win32 resource, class and desktop observations for reached startup APIs.

LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE | LOAD_LIBRARY_AS_IMAGE_RESOURCE prevents
execution of the 32-bit executable. Output stays in ignored build/.
"""
import ctypes,hashlib,json,os,sys
from pathlib import Path
def capture():
    if os.name!="nt":raise RuntimeError("Use the existing native Windows Python")
    from ctypes import wintypes as W
    root=Path.cwd().resolve();exe=root/"game/Psychonauts.exe"
    out=root/"build/fixtures/phase20/windows-resources.json"
    kernel=ctypes.WinDLL("kernel32",use_last_error=True);user=ctypes.WinDLL("user32",use_last_error=True)
    load=kernel.LoadLibraryExW;load.argtypes=[W.LPCWSTR,W.HANDLE,W.DWORD];load.restype=W.HMODULE
    free=kernel.FreeLibrary;free.argtypes=[W.HMODULE];free.restype=W.BOOL
    string=user.LoadStringA;string.argtypes=[W.HINSTANCE,W.UINT,ctypes.c_void_p,ctypes.c_int];string.restype=ctypes.c_int
    module=load(str(exe),None,0x60)
    if not module:raise ctypes.WinError(ctypes.get_last_error())
    rows=[]
    try:
        for identifier in (109,110,111):
            for capacity in (1,8,4096):
                buf=(ctypes.c_ubyte*(capacity+8))(*([0xa5]*(capacity+8)))
                n=string(module,identifier,buf,capacity)
                rows.append(dict(id=identifier,capacity=capacity,length=n,
                    buffer=list(buf),sha256=hashlib.sha256(bytes(buf[:n])).hexdigest()))
    finally:free(module)
    result=dict(source="Local user32.LoadStringA; resource-only PE mapping (no game execution)",
        exe_sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),acp=kernel.GetACP(),observations=rows)
    out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(result,indent=2)+"\n")
    print("Resource-only Win32 observations:",len(rows),"; ACP:",result["acp"])

def capture_icon(identifier=142,dimension=32):
    if os.name!="nt":raise RuntimeError("Use the existing native Windows Python")
    from ctypes import wintypes as W
    root=Path.cwd().resolve();exe=root/"game/Psychonauts.exe"
    kernel=ctypes.WinDLL("kernel32",use_last_error=True)
    user=ctypes.WinDLL("user32",use_last_error=True);gdi=ctypes.WinDLL("gdi32",use_last_error=True)
    class ICONINFO(ctypes.Structure):
        _fields_=[("icon",W.BOOL),("hot_x",W.DWORD),("hot_y",W.DWORD),("mask",W.HBITMAP),("color",W.HBITMAP)]
    class BITMAP(ctypes.Structure):
        _fields_=[("type",W.LONG),("width",W.LONG),("height",W.LONG),("stride",W.LONG),
            ("planes",W.WORD),("bits",W.WORD),("data",ctypes.c_void_p)]
    class INFO(ctypes.Structure):
        _fields_=[("size",W.DWORD),("width",W.LONG),("height",W.LONG),("planes",W.WORD),
            ("bits",W.WORD),("compression",W.DWORD),("bytes",W.DWORD),("x",W.LONG),("y",W.LONG),
            ("used",W.DWORD),("important",W.DWORD),("colors",W.DWORD*2)]
    kernel.LoadLibraryExW.argtypes=[W.LPCWSTR,W.HANDLE,W.DWORD];kernel.LoadLibraryExW.restype=W.HMODULE
    kernel.FreeLibrary.argtypes=[W.HMODULE];kernel.FreeLibrary.restype=W.BOOL
    user.LoadImageA.argtypes=[W.HINSTANCE,ctypes.c_void_p,W.UINT,ctypes.c_int,ctypes.c_int,W.UINT]
    user.LoadImageA.restype=W.HANDLE
    user.GetIconInfo.argtypes=[W.HANDLE,ctypes.POINTER(ICONINFO)];user.GetIconInfo.restype=W.BOOL
    user.DestroyIcon.argtypes=[W.HANDLE];user.DestroyIcon.restype=W.BOOL
    user.GetDC.argtypes=[W.HWND];user.GetDC.restype=W.HDC
    user.ReleaseDC.argtypes=[W.HWND,W.HDC];user.ReleaseDC.restype=ctypes.c_int
    gdi.GetObjectW.argtypes=[W.HANDLE,ctypes.c_int,ctypes.c_void_p];gdi.GetObjectW.restype=ctypes.c_int
    gdi.GetDIBits.argtypes=[W.HDC,W.HBITMAP,W.UINT,W.UINT,ctypes.c_void_p,ctypes.POINTER(INFO),W.UINT]
    gdi.GetDIBits.restype=ctypes.c_int
    gdi.DeleteObject.argtypes=[W.HANDLE];gdi.DeleteObject.restype=W.BOOL
    module=kernel.LoadLibraryExW(str(exe),None,0x60)
    if not module:raise ctypes.WinError(ctypes.get_last_error())
    icon=dc=None;details=ICONINFO()
    try:
        ctypes.set_last_error(0x12345678)
        icon=user.LoadImageA(module,ctypes.c_void_p(identifier),1,dimension,dimension,0x40)
        error=ctypes.get_last_error()
        if not icon:raise ctypes.WinError(error)
        if not user.GetIconInfo(icon,ctypes.byref(details)):raise ctypes.WinError(ctypes.get_last_error())
        color=BITMAP();mask=BITMAP()
        if not gdi.GetObjectW(details.color,ctypes.sizeof(color),ctypes.byref(color)):raise ctypes.WinError(ctypes.get_last_error())
        if not gdi.GetObjectW(details.mask,ctypes.sizeof(mask),ctypes.byref(mask)):raise ctypes.WinError(ctypes.get_last_error())
        dc=user.GetDC(None)
        def bitmap(handle,bits):
            info=INFO();info.size=40;info.width=dimension;info.height=-dimension;info.planes=1;info.bits=bits
            stride=((dimension*bits+31)//32)*4;buffer=(ctypes.c_ubyte*(stride*dimension))()
            n=gdi.GetDIBits(dc,handle,0,dimension,buffer,ctypes.byref(info),0)
            if n!=dimension:raise RuntimeError("GetDIBits returned an incomplete bitmap")
            return bytes(buffer),stride
        colors,cstride=bitmap(details.color,24);masks,mstride=bitmap(details.mask,1)
        rgba=bytearray()
        for y in range(dimension):
            for x in range(dimension):
                b,g,r=colors[y*cstride+3*x:y*cstride+3*x+3]
                a=0 if masks[y*mstride+x//8]&(0x80>>(x&7)) else 255
                rgba+=bytes((r,g,b,a))
        record=dict(source="Local user32.LoadImageA/GetIconInfo/gdi32.GetDIBits; resource-only mapping",
            exe_sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),returned_icon=True,last_error=error,
            icon=bool(details.icon),hotspot=[details.hot_x,details.hot_y],
            color=dict(width=color.width,height=color.height,planes=color.planes,bits=color.bits),
            mask=dict(width=mask.width,height=mask.height,planes=mask.planes,bits=mask.bits),
            rgba=list(rgba),rgba_sha256=hashlib.sha256(rgba).hexdigest(),
            transparent_pixels=sum(rgba[i]==0 for i in range(3,len(rgba),4)))
    finally:
        if dc:user.ReleaseDC(None,dc)
        if details.color:gdi.DeleteObject(details.color)
        if details.mask:gdi.DeleteObject(details.mask)
        if icon:user.DestroyIcon(icon)
        kernel.FreeLibrary(module)
    out=root/("build/fixtures/phase20/windows-icon.json"if identifier==142 else"build/fixtures/phase20/windows-icon-"+str(identifier)+".json")
    out.write_text(json.dumps(record,indent=2)+"\n")
    print("Resource-only icon:",identifier,dimension,"x",dimension,"SHA256",record["rgba_sha256"])

def capture_class():
    if os.name!="nt":raise RuntimeError("Use the existing native Windows Python")
    from ctypes import wintypes as W
    root=Path.cwd().resolve();exe=root/"game/Psychonauts.exe"
    kernel=ctypes.WinDLL("kernel32",use_last_error=True);user=ctypes.WinDLL("user32",use_last_error=True)
    callback_type=ctypes.WINFUNCTYPE(ctypes.c_ssize_t,W.HWND,W.UINT,W.WPARAM,W.LPARAM)
    messages=[]
    @callback_type
    def procedure(hwnd,message,wparam,lparam):
        messages.append(message);return 0
    class CLASS(ctypes.Structure):
        _fields_=[("size",W.UINT),("style",W.UINT),("proc",ctypes.c_void_p),
            ("class_extra",ctypes.c_int),("window_extra",ctypes.c_int),("instance",W.HINSTANCE),
            ("icon",W.HICON),("cursor",W.HANDLE),("brush",W.HBRUSH),("menu",ctypes.c_char_p),
            ("name",ctypes.c_char_p),("small",W.HICON)]
    kernel.GetModuleHandleW.argtypes=[W.LPCWSTR];kernel.GetModuleHandleW.restype=W.HMODULE
    kernel.LoadLibraryExW.argtypes=[W.LPCWSTR,W.HANDLE,W.DWORD];kernel.LoadLibraryExW.restype=W.HMODULE
    kernel.FreeLibrary.argtypes=[W.HMODULE];kernel.FreeLibrary.restype=W.BOOL
    user.LoadImageA.argtypes=[W.HINSTANCE,ctypes.c_void_p,W.UINT,ctypes.c_int,ctypes.c_int,W.UINT];user.LoadImageA.restype=W.HANDLE
    user.DestroyIcon.argtypes=[W.HANDLE];user.DestroyIcon.restype=W.BOOL
    user.RegisterClassExA.argtypes=[ctypes.POINTER(CLASS)];user.RegisterClassExA.restype=W.ATOM
    user.GetClassInfoExA.argtypes=[W.HINSTANCE,ctypes.c_char_p,ctypes.POINTER(CLASS)];user.GetClassInfoExA.restype=W.BOOL
    user.UnregisterClassA.argtypes=[ctypes.c_char_p,W.HINSTANCE];user.UnregisterClassA.restype=W.BOOL
    module=kernel.LoadLibraryExW(str(exe),None,0x60)
    if not module:raise ctypes.WinError(ctypes.get_last_error())
    icons=[];registered=False;instance=kernel.GetModuleHandleW(None)
    name=("PsychonautsNXContract_"+str(os.getpid())).encode("ascii")
    try:
        for ident,size in ((142,32),(143,16)):
            icon=user.LoadImageA(module,ctypes.c_void_p(ident),1,size,size,0x40)
            if not icon:raise ctypes.WinError(ctypes.get_last_error())
            icons.append(icon)
        definition=CLASS();definition.size=ctypes.sizeof(CLASS);definition.style=0x40
        definition.proc=ctypes.cast(procedure,ctypes.c_void_p).value;definition.instance=instance
        definition.icon,definition.small=icons;definition.name=name
        atom=user.RegisterClassExA(ctypes.byref(definition))
        if not atom:raise ctypes.WinError(ctypes.get_last_error())
        registered=True;info=CLASS();info.size=ctypes.sizeof(CLASS)
        got=bool(user.GetClassInfoExA(instance,name,ctypes.byref(info)))
        duplicate=user.RegisterClassExA(ctypes.byref(definition));duplicate_error=ctypes.get_last_error()
        record=dict(source="Native user32 class registry; synthetic class/procedure, owned resource-only icons; no window created",
            registered=True,atom_nonzero=bool(atom),retrieved=got,
            preserves_definition=all(getattr(definition,f)==getattr(info,f)for f in
                ("style","proc","class_extra","window_extra","instance","icon","cursor","brush","menu","name","small")),
            duplicate_return=int(duplicate),duplicate_error=duplicate_error,callback_messages=list(messages))
    finally:
        if registered:
            if not user.UnregisterClassA(name,instance):raise ctypes.WinError(ctypes.get_last_error())
        for icon in icons:user.DestroyIcon(icon)
        kernel.FreeLibrary(module)
    record["callback_messages"]=list(messages)
    (root/"build/fixtures/phase20/windows-class.json").write_text(json.dumps(record,indent=2)+"\n")
    print("Native class observation:",json.dumps(record))

def capture_desktop():
    if os.name!="nt":raise RuntimeError("Use the existing native Windows Python")
    from ctypes import wintypes as W
    user=ctypes.WinDLL("user32",use_last_error=True)
    user.GetDesktopWindow.argtypes=[];user.GetDesktopWindow.restype=W.HWND
    user.GetWindowRect.argtypes=[W.HWND,ctypes.POINTER(W.RECT)];user.GetWindowRect.restype=W.BOOL
    hwnd=user.GetDesktopWindow();rect=W.RECT()
    if not hwnd or not user.GetWindowRect(hwnd,ctypes.byref(rect)):raise ctypes.WinError(ctypes.get_last_error())
    result=dict(source="Read-only local user32 desktop queries; not the deterministic guest display profile",
        handle_nonzero=True,bounds=[rect.left,rect.top,rect.right,rect.bottom])
    (Path.cwd()/"build/fixtures/phase20/windows-desktop.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result))
if __name__=="__main__":
    if sys.argv[1:]==["--icon"]:capture_icon()
    elif sys.argv[1:]==["--small-icon"]:capture_icon(143,16)
    elif sys.argv[1:]==["--class"]:capture_class()
    elif sys.argv[1:]==["--desktop"]:capture_desktop()
    elif not sys.argv[1:]:capture()
    else:raise SystemExit("Usage: capture_windows_resources.py [--icon|--small-icon|--class|--desktop]")
