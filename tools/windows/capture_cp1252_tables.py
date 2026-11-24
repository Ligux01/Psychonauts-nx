#!/usr/bin/env python3
"""Measure what the sound DLLs' C runtime asks Windows when it builds its character tables (roadmap M6).

At start-up the statically linked C runtime of isactwin.dll and AudioDrv.dll (_setmbcp, setSBUpLow)
converts the 256 characters of the ANSI code page to UTF-16 (MultiByteToWideChar, MB_PRECOMPOSED),
asks for their character types (GetStringTypeW, CT_CTYPE1) and maps them to lower and upper case
(LCMapStringW with locale 0) and back (WideCharToMultiByte). This probe makes those calls on the
real kernel32 of this machine for code page 1252 (the US English ANSI code page the port reports)
and writes the answers to manifests/windows/cp1252_tables_reference.json.

Run from the repository root with a new output directory as the only argument.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture_crt_atan2 as C

ROOT = Path(__file__).resolve().parents[2]
SOURCE = r'''#include <windows.h>
void *memcpy(void*d,const void*s,size_t n){unsigned char*a=d;const unsigned char*b=s;while(n--)*a++=*b++;return d;}
void *memset(void*d,int c,size_t n){unsigned char*a=d;while(n--)*a++=(unsigned char)c;return d;}
static char t[65536];static unsigned n;
static void str(const char*s){while(*s)t[n++]=*s++;}
static void hex(unsigned v){const char*d="0123456789abcdef";t[n++]='"';for(int s=28;s>=0;s-=4)t[n++]=d[(v>>s)&15];t[n++]='"';}
typedef int (__stdcall *mb2wc)(unsigned,unsigned,const char*,int,unsigned short*,int);
typedef int (__stdcall *wc2mb)(unsigned,unsigned,const unsigned short*,int,char*,int,const char*,int*);
typedef int (__stdcall *strtype)(unsigned,const unsigned short*,int,unsigned short*);
typedef int (__stdcall *lcmap)(unsigned,unsigned,const unsigned short*,int,unsigned short*,int);
static void list16(const char*label,const unsigned short*v,int count){str("\"");str(label);str("\":[");for(int i=0;i<count;i++){if(i)str(",");hex(v[i]);}str("]");}
static void list8(const char*label,const unsigned char*v,int count){str("\"");str(label);str("\":[");for(int i=0;i<count;i++){if(i)str(",");hex(v[i]);}str("]");}
void probe_entry(void){
 HMODULE k=GetModuleHandleA("kernel32.dll");if(!k)ExitProcess(90);
 mb2wc to_wide=(mb2wc)GetProcAddress(k,"MultiByteToWideChar");wc2mb to_multi=(wc2mb)GetProcAddress(k,"WideCharToMultiByte");
 strtype types=(strtype)GetProcAddress(k,"GetStringTypeW");lcmap map=(lcmap)GetProcAddress(k,"LCMapStringW");
 if(!to_wide||!to_multi||!types||!map)ExitProcess(91);
 static char bytes[256];static unsigned short wide[256],ctype1[256],ctype2[256],ctype3[256],lower[256],upper[256];static unsigned char lower_b[256],upper_b[256];
 for(int i=0;i<256;i++)bytes[i]=(char)i;
 int r1=to_wide(1252,1,bytes,256,wide,256);
 int r2=types(1,wide,256,ctype1);int r3=types(2,wide,256,ctype2);int r4=types(4,wide,256,ctype3);
 int r5=map(0,0x100,wide,256,lower,256);int r6=map(0,0x200,wide,256,upper,256);
 int r7=to_multi(1252,0,lower,256,(char*)lower_b,256,0,0);int r8=to_multi(1252,0,upper,256,(char*)upper_b,256,0,0);
 unsigned short probe_in[1]={0},probe_out[1]={0xffff};int r9=types(1,probe_in,1,probe_out);
 str("{\"results\":[");hex(r1);str(",");hex(r2);str(",");hex(r3);str(",");hex(r4);str(",");hex(r5);str(",");hex(r6);str(",");hex(r7);str(",");hex(r8);str(",");hex(r9);str("],");
 str("\"nul_ctype1\":");hex(probe_out[0]);str(",");
 list16("wide",wide,256);str(",");list16("ctype1",ctype1,256);str(",");list16("ctype2",ctype2,256);str(",");list16("ctype3",ctype3,256);str(",");
 list16("lower",lower,256);str(",");list16("upper",upper,256);str(",");list8("lower_bytes",lower_b,256);str(",");list8("upper_bytes",upper_b,256);
 str("}\n");DWORD w;WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),t,n,&w,0);ExitProcess(0);
}
'''


def main():
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True)
    (out / "probe.c").write_text(SOURCE)
    for command in (
        [C.GCC, "-m32", "-O1", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
         "-fno-asynchronous-unwind-tables", "-c", C.wsl(out / "probe.c"), "-o", C.wsl(out / "probe.o")],
        ["ld", "-mi386pe", "--entry", "_probe_entry", "--subsystem", "console", "--image-base", "0x10000000",
         "-o", str(out / "probe.exe"), str(out / "probe.o"), str(C.SUPPORT / "kernel32.a")],
        [str(out / "probe.exe")],
    ):
        done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        if done.returncode:
            raise SystemExit(f"{command[0]} failed {done.returncode}: {done.stderr}")
    result = json.loads(done.stdout)
    for key in ("results", "nul_ctype1"):
        pass
    tables = {k: ([int(x, 16) for x in v] if isinstance(v, list) else int(v, 16)) for k, v in result.items()}
    manifest = dict(code_page=1252, locale=0, kernel32="this machine's (WSL host)", **tables,
                    source_sha256=hashlib.sha256(SOURCE.encode()).hexdigest(),
                    probe_sha256=hashlib.sha256((out / "probe.exe").read_bytes()).hexdigest())
    (ROOT / "manifests/windows/cp1252_tables_reference.json").write_text(json.dumps(manifest) + "\n")
    print(json.dumps({k: (v if not isinstance(v, list) else len(v)) for k, v in manifest.items()}))


if __name__ == "__main__":
    main()
