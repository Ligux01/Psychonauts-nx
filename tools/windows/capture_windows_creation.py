"""Independent native USER32 creation trace; synthetic procedure, no game execution."""
import ctypes as C,json,os
from pathlib import Path
def capture():
    if os.name!="nt":raise RuntimeError("Run with installed Windows Python")
    from ctypes import wintypes as W
    user=C.WinDLL("user32",use_last_error=True);kernel=C.WinDLL("kernel32",use_last_error=True)
    PROC=C.WINFUNCTYPE(C.c_ssize_t,W.HWND,W.UINT,W.WPARAM,W.LPARAM)
    class WC(C.Structure):
        _fields_=[("size",W.UINT),("style",W.UINT),("proc",PROC),("cls_extra",C.c_int),("win_extra",C.c_int),
            ("instance",W.HINSTANCE),("icon",W.HICON),("cursor",W.HANDLE),("brush",W.HBRUSH),
            ("menu",C.c_char_p),("name",C.c_char_p),("small",W.HICON)]
    class CS(C.Structure):
        _fields_=[("param",C.c_void_p),("instance",W.HINSTANCE),("menu",W.HMENU),("parent",W.HWND),
            ("cy",C.c_int),("cx",C.c_int),("y",C.c_int),("x",C.c_int),("style",W.LONG),
            ("title",C.c_char_p),("cls",C.c_char_p),("exstyle",W.DWORD)]
    kernel.GetModuleHandleW.argtypes=[W.LPCWSTR];kernel.GetModuleHandleW.restype=W.HMODULE
    user.DefWindowProcA.argtypes=[W.HWND,W.UINT,W.WPARAM,W.LPARAM];user.DefWindowProcA.restype=C.c_ssize_t
    user.RegisterClassExA.argtypes=[C.POINTER(WC)];user.RegisterClassExA.restype=W.ATOM
    user.UnregisterClassA.argtypes=[C.c_char_p,W.HINSTANCE];user.UnregisterClassA.restype=W.BOOL
    user.CreateWindowExA.argtypes=[W.DWORD,C.c_char_p,C.c_char_p,W.DWORD,C.c_int,C.c_int,C.c_int,C.c_int,
        W.HWND,W.HMENU,W.HINSTANCE,C.c_void_p];user.CreateWindowExA.restype=W.HWND
    user.DestroyWindow.argtypes=[W.HWND];user.DestroyWindow.restype=W.BOOL
    user.GetDesktopWindow.argtypes=[];user.GetDesktopWindow.restype=W.HWND
    user.GetWindowRect.argtypes=[W.HWND,C.POINTER(W.RECT)];user.GetWindowRect.restype=W.BOOL
    user.GetClientRect.argtypes=[W.HWND,C.POINTER(W.RECT)];user.GetClientRect.restype=W.BOOL
    parent=user.GetDesktopWindow();instance=kernel.GetModuleHandleW(None);rows=[];mode="";phase=""
    def payload(msg,lparam):
        if not lparam:return None
        if msg==0x24:return list(C.cast(lparam,C.POINTER(C.c_int32*10)).contents)
        if msg==0x83:return list(C.cast(lparam,C.POINTER(C.c_int32*4)).contents)
        if msg in (0x81,1):
            c=C.cast(lparam,C.POINTER(CS)).contents
            return dict(param=bool(c.param),instance_matches=c.instance==instance,menu=bool(c.menu),
                parent_is_desktop=c.parent==parent,cy=c.cy,cx=c.cx,y=c.y,x=c.x,style=c.style,
                title=c.title.decode("ascii"),cls=c.cls.decode("ascii"),exstyle=c.exstyle)
        return None
    @PROC
    def procedure(hwnd,msg,w,l):
        row=dict(phase=phase,message=msg,wparam=int(w),lparam_scalar=int(l)if msg not in (0x24,0x83,0x81,1,0x46,0x47)else None,
            before=payload(msg,l))
        if mode=="reject-nccreate"and msg==0x81:result=0
        elif mode=="reject-create"and msg==1:result=-1
        else:result=user.DefWindowProcA(hwnd,msg,w,l)
        row.update(result=int(result),after=payload(msg,l));rows.append(row)
        return result
    name=("PsychonautsNXCreation_"+str(os.getpid())).encode("ascii")
    wc=WC();wc.size=C.sizeof(WC);wc.style=0x40;wc.proc=procedure;wc.instance=instance;wc.name=name
    if not user.RegisterClassExA(C.byref(wc)):raise C.WinError(C.get_last_error())
    observations=[]
    try:
        for mode in ("normal","reject-nccreate","reject-create"):
            rows=[];phase="create"
            hwnd=user.CreateWindowExA(0,name,b"Psychonauts-NX reference",0x00c00000,0,0,640,480,parent,None,instance,None)
            creation=list(rows);outer=W.RECT();client=W.RECT()
            if hwnd:
                if not user.GetWindowRect(hwnd,C.byref(outer))or not user.GetClientRect(hwnd,C.byref(client)):raise C.WinError(C.get_last_error())
                phase="destroy"
                if not user.DestroyWindow(hwnd):raise C.WinError(C.get_last_error())
            observations.append(dict(mode=mode,created=bool(hwnd),creation=creation,all_messages=list(rows),
                outer=list((outer.left,outer.top,outer.right,outer.bottom)),client=list((client.left,client.top,client.right,client.bottom))))
    finally:user.UnregisterClassA(name,instance)
    out=Path.cwd()/"build/fixtures/phase21/windows-creation.json"
    out.write_text(json.dumps(dict(source="Native user32.CreateWindowExA + DefWindowProcA; synthetic hidden CS_CLASSDC class",
        pointer_bits=C.sizeof(C.c_void_p)*8,observations=observations),indent=2)+"\n")
    print(json.dumps([dict(mode=o["mode"],created=o["created"],messages=[x["message"]for x in o["creation"]],
        outer=o["outer"],client=o["client"])for o in observations]))
def capture_crt():
    if os.name!="nt":raise RuntimeError("Use installed Windows Python")
    cases=[(b"INFO:test",b"info:",5),(b"ab",b"AZ",2),(b"AZ",b"ab",2),(b"",b"x",1),(b"x",b"",1),(b"ABC",b"abc",0)]
    rows=[]
    for dll in ("msvcrt","ucrtbase"):
        crt=C.CDLL(dll);fn=crt._strnicmp
        fn.argtypes=[C.c_char_p,C.c_char_p,C.c_size_t];fn.restype=C.c_int
        rows.extend(dict(runtime=dll,a=list(a),b=list(b),count=n,result=fn(a,b,n))for a,b,n in cases)
    moves=[]
    for dll in("msvcrt","ucrtbase"):
        crt=C.CDLL(dll);fn=crt.memmove;fn.argtypes=[C.c_void_p,C.c_void_p,C.c_size_t];fn.restype=C.c_void_p
        for dst,src,count in((2,0,8),(0,2,8),(0,0,8),(3,5,0)):
            data=(C.c_ubyte*16)(*range(16));base=C.addressof(data)
            result=fn(base+dst,base+src,count)
            moves.append(dict(runtime=dll,dst=dst,src=src,count=count,result_offset=result-base,buffer=list(data)))
    out=Path.cwd()/"build/fixtures/phase21/windows-crt.json";out.write_text(json.dumps(dict(strnicmp=rows,memmove=moves),indent=2)+"\n")
    print("Native CRT comparisons:",len(rows),"; results:",[r["result"]for r in rows])
def capture_version():
    if os.name!="nt":raise RuntimeError("Use installed Windows Python")
    kernel=C.WinDLL("kernel32",use_last_error=True)
    kernel.GetVersionExA.argtypes=[C.c_void_p];kernel.GetVersionExA.restype=C.c_int
    rows=[]
    for size in(148,147):
        buf=(C.c_ubyte*164)(*([0xa5]*164));C.c_uint32.from_buffer(buf).value=size
        C.set_last_error(0x12345678);result=kernel.GetVersionExA(buf)
        fields=list((C.c_uint32*5).from_buffer(buf))
        rows.append(dict(size=size,result=result,last_error=C.get_last_error(),fields=fields,
            guards_unchanged=bytes(buf[148:])==bytes([0xa5])*16,csd_first=int(buf[20]),buffer=list(buf[:148])))
    (Path.cwd()/"build/fixtures/phase21/windows-version.json").write_text(json.dumps(rows,indent=2)+"\n")
    print("Native version query:",[{k:v for k,v in row.items()if k!="buffer"}for row in rows])
def capture_file():
    if os.name!="nt":raise RuntimeError("Use installed Windows Python")
    import hashlib
    from ctypes import wintypes as W
    kernel=C.WinDLL("kernel32",use_last_error=True)
    kernel.CreateFileA.argtypes=[C.c_char_p,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];kernel.CreateFileA.restype=W.HANDLE
    kernel.GetFileSize.argtypes=[W.HANDLE,C.POINTER(W.DWORD)];kernel.GetFileSize.restype=W.DWORD
    kernel.ReadFile.argtypes=[W.HANDLE,C.c_void_p,W.DWORD,C.POINTER(W.DWORD),C.c_void_p];kernel.ReadFile.restype=W.BOOL
    kernel.SetFilePointer.argtypes=[W.HANDLE,W.LONG,C.POINTER(W.LONG),W.DWORD];kernel.SetFilePointer.restype=W.DWORD
    kernel.CloseHandle.argtypes=[W.HANDLE];kernel.CloseHandle.restype=W.BOOL
    path=next(p for p in(Path.cwd()/"game").iterdir()if p.name.lower()=="psychonautsdata2.pkg")
    handle=kernel.CreateFileA(str(path).encode("ascii"),0x80000000,1,None,3,0x80,None)
    if handle in(None,C.c_void_p(-1).value):raise C.WinError(C.get_last_error())
    high=W.DWORD();low=kernel.GetFileSize(handle,C.byref(high));size=low+(high.value<<32)
    probes=[]
    try:
        for offset,count in((0,64),(size-5,16),(size,16)):
            if kernel.SetFilePointer(handle,offset,None,0)!=offset:raise C.WinError(C.get_last_error())
            data=(C.c_ubyte*(count+8))(*([0xa5]*(count+8)));got=W.DWORD(0xffffffff)
            result=kernel.ReadFile(handle,data,count,C.byref(got),None)
            probes.append(dict(offset=offset,count=count,success=bool(result),returned=int(got.value),
                returned_sha256=hashlib.sha256(bytes(data[:got.value])).hexdigest(),
                tail_unchanged=bytes(data[got.value:])==bytes([0xa5])*(count+8-got.value)))
        seeks=[]
        for low,high_input,origin in((0,None,0),(512,None,1),(-5,None,2),(-1,None,0),(17,1,0),(-17,0,1)):
            high_value=W.LONG(high_input)if high_input is not None else None
            C.set_last_error(0)
            value=kernel.SetFilePointer(handle,low,C.byref(high_value)if high_value is not None else None,origin)
            seeks.append(dict(low=low,high_input=high_input,origin=origin,result=value,
                high_output=high_value.value if high_value is not None else None,last_error=C.get_last_error()))
    finally:
        closed=bool(kernel.CloseHandle(handle))
    record=dict(source="Native Windows read-only CreateFileA/GetFileSize/SetFilePointer/ReadFile/CloseHandle",
        logical_name="PsychonautsData2.pkg",bytes=size,closed=closed,probes=probes,seeks=seeks)
    (Path.cwd()/"build/fixtures/phase21/windows-file.json").write_text(json.dumps(record,indent=2)+"\n")
    print("Native file reference:",size,"bytes; read lengths",[r["returned"]for r in probes],
        "; tails preserved:",all(r["tail_unchanged"]for r in probes))
if __name__=="__main__":
    import sys
    if sys.argv[1:]==["--file"]:capture_file()
    elif sys.argv[1:]==["--version"]:capture_version()
    elif sys.argv[1:]==["--crt"]:capture_crt()
    elif not sys.argv[1:]:capture()
    else:raise SystemExit("Usage: capture_windows_creation.py [--crt|--version|--file]")
