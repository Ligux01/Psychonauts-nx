"""Capture only the local Win32 NLS inputs reached by the owned Steam DLL.

Uses Python's standard-library ctypes and synthetic CP1252 character data.
No proprietary DLL is loaded or executed; no registry/client/network is used.
"""
import argparse,ctypes,json,os,sys
from pathlib import Path

def capture(destination):
    if os.name!="nt":raise RuntimeError("Run with an existing native Windows Python.")
    from ctypes import wintypes as W
    root=Path.cwd().resolve();destination=Path(destination).resolve()
    if not (root/"tools/contracts/steam_dependency.py").is_file() or not destination.is_relative_to(root/"build"):
        raise ValueError("Run in the project root; output must stay under ignored build/.")
    kernel=ctypes.WinDLL("kernel32",use_last_error=True)
    decode=kernel.MultiByteToWideChar
    decode.argtypes=[W.UINT,W.DWORD,ctypes.c_char_p,ctypes.c_int,ctypes.POINTER(ctypes.c_wchar),ctypes.c_int]
    decode.restype=ctypes.c_int
    types=kernel.GetStringTypeW
    types.argtypes=[W.DWORD,ctypes.c_wchar_p,ctypes.c_int,ctypes.POINTER(W.WORD)]
    types.restype=W.BOOL
    cases=kernel.LCMapStringW
    cases.argtypes=[W.DWORD,W.DWORD,ctypes.c_wchar_p,ctypes.c_int,ctypes.POINTER(ctypes.c_wchar),ctypes.c_int]
    cases.restype=ctypes.c_int
    encode=kernel.WideCharToMultiByte
    encode.argtypes=[W.UINT,W.DWORD,ctypes.c_wchar_p,ctypes.c_int,ctypes.POINTER(ctypes.c_char),ctypes.c_int,ctypes.c_char_p,ctypes.POINTER(W.BOOL)]
    encode.restype=ctypes.c_int
    chars=ctypes.create_unicode_buffer(256);flags=(W.WORD*256)()
    if decode(1252,0,bytes(range(256)),256,chars,256)!=256:raise ctypes.WinError(ctypes.get_last_error())
    text="".join(chars[i]for i in range(256))
    if not types(1,text,256,flags):raise ctypes.WinError(ctypes.get_last_error())
    unicode=[ord(c)for c in text];tables={}
    for name,mode in (("lower",0x100),("upper",0x200)):
        table=[]
        for c in text:
            n=cases(0,mode,c,1,None,0)
            if n<=0:raise ctypes.WinError(ctypes.get_last_error())
            result=ctypes.create_unicode_buffer(n)
            if cases(0,mode,c,1,result,n)!=n:raise ctypes.WinError(ctypes.get_last_error())
            table.append([ord(result[i])for i in range(n)])
        tables[name]=table
    points=sorted({v for table in tables.values()for row in table for v in row})
    encoded=[]
    for cp in points:
        result=ctypes.create_string_buffer(8);used=W.BOOL()
        n=encode(1252,0,chr(cp),1,result,8,None,ctypes.byref(used))
        if n<=0:raise ctypes.WinError(ctypes.get_last_error())
        encoded.append([int(bool(used.value)),*result.raw[:n]])
    get_locale=kernel.GetUserDefaultLocaleName
    get_locale.argtypes=[ctypes.POINTER(ctypes.c_wchar),ctypes.c_int];get_locale.restype=ctypes.c_int
    locale=ctypes.create_unicode_buffer(85)
    if not get_locale(locale,85):raise ctypes.WinError(ctypes.get_last_error())
    records={
        "windows-nls.json":dict(source="Local Windows kernel32 APIs; synthetic CP1252 byte range",codepage=1252,unicode=unicode,ctype1=list(flags),os=str(sys.getwindowsversion())),
        "windows-case.json":dict(source="Local kernel32 LCMapStringW",locale=0,**tables,culture=locale.value),
        "windows-encode.json":dict(source="Local Windows WideCharToMultiByte CP1252 flags 0",unicode=points,encoded=encoded)}
    destination.mkdir(parents=True,exist_ok=True)
    for name,data in records.items():(destination/name).write_text(json.dumps(data,indent=2),encoding="utf-8")
    return dict(characters=256,encoding_characters=len(points),locale=locale.value)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-directory",type=Path,default=Path("build/fixtures/phase20"))
    args=parser.parse_args()
    print(json.dumps(capture(args.output_directory)))
if __name__=="__main__":main()
