#!/usr/bin/env python3
"""Measure ID3DXConstantTable::SetVectorArray of the real 32-bit d3dx9_40.dll for float4 constants.

Run from the repository root with a new output directory as the only argument. The device passed
to the table is a stand-in whose SetVertexShaderConstantF and SetPixelShaderConstantF record
their arguments and return D3D_OK; any other device method ends the probe (exit 70 + slot is not
recoverable, so the probe exits 70), which would show that the DLL calls more than those two.
Tables: the game's WorkResource/PixelShaders/fpo/ConstantAlphaBlit.fpo (ps_2_0, $constantAlpha a
float4 in c0, the call the game makes at 0x67D307) and the authored vs_2_0 table of
capture_d3dx_constant_table.py (two float4 constants, c0 and c1).
Writes manifests/windows/d3dx_set_vector_windows_reference.json.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture_d3dx_constant_table as T

ROOT = Path(__file__).resolve().parents[2]
SOURCE = r'''#include <windows.h>
SHADERS
void *memcpy(void*d,const void*s,size_t n){unsigned char*a=d;const unsigned char*b=s;while(n--)*a++=*b++;return d;}
void *memset(void*d,int c,size_t n){unsigned char*a=d;while(n--)*a++=(unsigned char)c;return d;}
static char t[16384];static unsigned n;
static void str(const char*s){while(*s)t[n++]=*s++;}
static void hex(unsigned v){const char*d="0123456789abcdef";t[n++]='"';for(int s=28;s>=0;s-=4)t[n++]=d[(v>>s)&15];t[n++]='"';}
static int calls;
static void record(unsigned slot,unsigned start,const unsigned*data,unsigned count){
 if(calls++)str(",");str("{\"slot\":");hex(slot);str(",\"start\":");hex(start);str(",\"count\":");hex(count);str(",\"data\":[");
 for(unsigned i=0;i<4*count&&i<64;i++){if(i)str(",");hex(data[i]);}str("]}");
}
static long __stdcall vs_f(void*self,unsigned start,const unsigned*data,unsigned count){(void)self;record(94,start,data,count);return 0;}
static long __stdcall ps_f(void*self,unsigned start,const unsigned*data,unsigned count){(void)self;record(109,start,data,count);return 0;}
static void __stdcall other(void){ExitProcess(70);}
static void *device_vtable[119];static void *device[1]={device_vtable};
typedef long (__stdcall *get_table)(const unsigned*,void**);
typedef void* (__stdcall *get_constant)(void*,void*,unsigned);
typedef long (__stdcall *set_vector_array)(void*,void*,void*,const unsigned*,unsigned);
typedef unsigned long (__stdcall *release)(void*);
static const unsigned vectors[12]={0x3f800000u,0x40000000u,0x40400000u,0x3f000000u,0xbf800000u,0x41200000u,0x3dcccccdu,0x00000000u,0x7f7fffffu,0x80000000u,0x3eaaaaabu,0x42c80000u};
static void one(get_table f,const char*label,const unsigned*code,unsigned index,unsigned count){
 void *table=0;long hr=f(code,&table);if(hr<0||!table)ExitProcess(91);
 void **vt=*(void***)table;void *h=((get_constant)vt[8])(table,0,index);if(!h)ExitProcess(92);
 str("\"");str(label);str("\":{\"calls\":[");calls=0;
 long r=((set_vector_array)vt[20])(table,device,h,vectors,count);
 str("],\"hr\":");hex((unsigned)r);str("}");((release)vt[2])(table);
}
void probe_entry(void){
 for(unsigned i=0;i<119;i++)device_vtable[i]=(void*)other;device_vtable[94]=(void*)vs_f;device_vtable[109]=(void*)ps_f;
 HMODULE dll=LoadLibraryA("C:\\Windows\\SysWOW64\\d3dx9_40.dll");
 get_table f=dll?(get_table)GetProcAddress(dll,"D3DXGetShaderConstantTable"):0;if(!f)ExitProcess(90);
 str("{");
 one(f,"ps_c0_count1",blit,0,1);str(",");one(f,"ps_c0_count2",blit,0,2);str(",");one(f,"ps_c0_count0",blit,0,0);str(",");
 one(f,"vs_c0_count1",good,0,1);str(",");one(f,"vs_c1_count1",good,1,1);str(",");one(f,"vs_c0_count2",good,0,2);str(",");one(f,"vs_c0_count3",good,0,3);
 str("}\n");DWORD w;WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),t,n,&w,0);ExitProcess(0);
}
'''


def main():
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True)
    blit = (ROOT / "game/WorkResource/PixelShaders/fpo/ConstantAlphaBlit.fpo").read_bytes()
    words = [int.from_bytes(blit[i:i + 4], "little") for i in range(0, len(blit), 4)]
    fmt = lambda name, values: "static const unsigned %s[]={%s};" % (name, ",".join("0x%xu" % x for x in values))
    source = SOURCE.replace("SHADERS", "\n".join((fmt("blit", words), fmt("good", T.GOOD))))
    (out / "probe.c").write_text(source)
    kernel = ROOT / "build/fixtures/phase52/inverse/windows-x86/kernel32.a"
    for command in (
        [T.GCC, "-m32", "-O1", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
         "-fno-asynchronous-unwind-tables", "-c", T.wsl(out / "probe.c"), "-o", T.wsl(out / "probe.o")],
        ["ld", "-mi386pe", "--entry", "_probe_entry", "--subsystem", "console", "--image-base", "0x10000000",
         "-o", str(out / "probe.exe"), str(out / "probe.o"), str(kernel)],
        [str(out / "probe.exe")],
    ):
        done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        if done.returncode:
            raise SystemExit(f"{command[0]} failed {done.returncode}: {done.stderr}")
    result = json.loads(done.stdout)
    manifest = dict(method="ID3DXConstantTable::SetVectorArray", dll="d3dx9_40.dll", cases=result,
                    shader_sha256=hashlib.sha256(blit).hexdigest(),
                    source_sha256=hashlib.sha256(source.encode()).hexdigest(),
                    probe_sha256=hashlib.sha256((out / "probe.exe").read_bytes()).hexdigest())
    (ROOT / "manifests/windows/d3dx_set_vector_windows_reference.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
