#!/usr/bin/env python3
"""Measure D3DXGetShaderConstantTable on the real 32-bit DLL with authored shaders.

Run from the repository root with the output directory as the only argument.
Writes manifests/windows/d3dx_constant_table_windows_reference.json.
"""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
GCC = "/mnt/c/msys64/ucrt64/bin/gcc.exe"
BODY = [0x0200001f, 0x80000000, 0x900f0000, 0x02000001, 0xc00f0000, 0x90e40000, 0xffff]


def table(constants=2):
    names = [b"alpha\0", b"beta\0"]
    creator, target = b"authored\0", b"vs_2_0\0"
    info, types = 28, 28 + 20 * 2
    strings, offsets, blob = types + 16, {}, b""
    for key, text in (("alpha", names[0]), ("beta", names[1]), ("creator", creator), ("target", target)):
        offsets[key] = strings + len(blob)
        blob += text
    head = struct.pack("<7I", 28, offsets["creator"], 0xfffe0200, constants, info, 0, offsets["target"])
    rows = (struct.pack("<IHHHHII", offsets["alpha"], 2, 0, 1, 0, types, 0) +
            struct.pack("<IHHHHII", offsets["beta"], 2, 1, 1, 0, types, 0))
    raw = head + rows + struct.pack("<6HI", 1, 3, 1, 4, 1, 0, 0) + blob
    return raw + bytes((4 - len(raw) % 4) % 4)


def shader(raw):
    words = struct.unpack("<%dI" % (len(raw) // 4), raw)
    return [0xfffe0200, ((len(words) + 1) << 16) | 0xfffe, 0x42415443, *words, *BODY]


def empty_table():
    """No constants: the info offset is zero, as compilers emit it."""
    creator, target = b"authored\0", b"vs_2_0\0"
    head = struct.pack("<7I", 28, 28 + len(target), 0xfffe0200, 0, 0, 0x100, 28)
    raw = head + target + creator
    return raw + bytes((4 - len(raw) % 4) % 4)


EMPTY = shader(empty_table())
GOOD = shader(table())
PLAIN = [0xfffe0200, *BODY]
BAD = list(GOOD)
BAD[6] = 0x0fffffff
SOURCE = r'''#include <windows.h>
SHADERS
void *memcpy(void*d,const void*s,size_t n){unsigned char*a=d;const unsigned char*b=s;while(n--)*a++=*b++;return d;}
void *memset(void*d,int c,size_t n){unsigned char*a=d;while(n--)*a++=(unsigned char)c;return d;}
static char t[4096];static unsigned n;
static void str(const char*s){while(*s)t[n++]=*s++;}
static void hex(unsigned v){const char*d="0123456789abcdef";t[n++]='"';for(int s=28;s>=0;s-=4)t[n++]=d[(v>>s)&15];t[n++]='"';}
typedef long (__stdcall *get_table)(const unsigned*,void**);
typedef struct {const char *creator;unsigned version,constants;} Desc;
typedef long (__stdcall *get_desc)(void*,Desc*);
typedef void* (__stdcall *get_constant)(void*,void*,unsigned);
typedef unsigned long (__stdcall *release)(void*);
static void query(get_table f,const char *label,const unsigned *code){
 void *table=(void*)0x1234;long hr=f(code,&table);
 str("\"");str(label);str("\":{\"hr\":");hex((unsigned)hr);str(",\"table_null\":");str(table?"false":"true");
 if(hr>=0&&table){
  void **vt=*(void***)table;Desc d={0,0,0};long r=((get_desc)vt[5])(table,&d);
  str(",\"desc_hr\":");hex((unsigned)r);str(",\"version\":");hex(d.version);str(",\"constants\":");hex(d.constants);
  str(",\"creator\":\"");str(d.creator?d.creator:"");str("\",\"handles\":[");
  for(unsigned i=0;i<4;i++){void *h=((get_constant)vt[8])(table,0,i);if(i)str(",");str(h?"true":"false");}
  str("]");((release)vt[2])(table);
 }
 str("}");
}
void probe_entry(void){
 HMODULE dll=LoadLibraryA("C:\\Windows\\SysWOW64\\d3dx9_40.dll");
 get_table f=dll?(get_table)GetProcAddress(dll,"D3DXGetShaderConstantTable"):0;if(!f)ExitProcess(90);
 str("{");query(f,"with_table",good);str(",");query(f,"no_table",plain);str(",");query(f,"bad_count",bad_table);str(",");query(f,"empty_table",empty);str("}\n");
 DWORD w;WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),t,n,&w,0);ExitProcess(0);
}
'''


def wsl(path):
    return "//wsl.localhost/Ubuntu" + str(path)


def main():
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    fmt = lambda name, words: "static const unsigned %s[]={%s};" % (name, ",".join("0x%xu" % x for x in words))
    source = SOURCE.replace("SHADERS", "\n".join((fmt("good", GOOD), fmt("plain", PLAIN), fmt("bad_table", BAD), fmt("empty", EMPTY))))
    (out / "probe.c").write_text(source)
    kernel = Path(__file__).resolve().parents[2] / ("build/fixtures/phase52/inverse/windows-x86/kernel32.a")
    for command in (
        [GCC, "-m32", "-O1", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
         "-fno-asynchronous-unwind-tables", "-c", wsl(out / "probe.c"), "-o", wsl(out / "probe.o")],
        ["ld", "-mi386pe", "--entry", "_probe_entry", "--subsystem", "console", "--image-base", "0x10000000",
         "-o", str(out / "probe.exe"), str(out / "probe.o"), str(kernel)],
        [str(out / "probe.exe")],
    ):
        done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        if done.returncode:
            raise SystemExit(f"{command[0]} failed {done.returncode}: {done.stderr}")
    result = json.loads(done.stdout)
    manifest = dict(function="D3DXGetShaderConstantTable", dll="d3dx9_40.dll", cases=result,
                    source_sha256=hashlib.sha256(source.encode()).hexdigest(),
                    probe_sha256=hashlib.sha256((out / "probe.exe").read_bytes()).hexdigest())
    (ROOT / "manifests/windows/d3dx_constant_table_windows_reference.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
