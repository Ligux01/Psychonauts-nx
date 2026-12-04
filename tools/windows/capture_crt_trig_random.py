#!/usr/bin/env python3
"""Compare real VC90 _CIsin/_CIcos with host libm on random reached-shape radians.

Run from the repository root: capture_crt_trig_random.py OUT
Writes OUT/rows.bin and manifests/windows/crt_trig_random_windows_reference.json.
"""
import hashlib
import json
import math
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools.contracts.crt_trig_contract import extended  # noqa: E402

GCC = "/mnt/c/msys64/ucrt64/bin/gcc.exe"
SUPPORT = Path(__file__).resolve().parents[2] / ("build/fixtures/phase49/windows-trig-tan")
COUNT = 500000
LIMIT = 8 * math.pi
SOURCE = r'''#include <windows.h>
void *memcpy(void*d,const void*s,size_t n){unsigned char*a=d;const unsigned char*b=s;while(n--)*a++=*b++;return d;}
void *memset(void*d,int c,size_t n){unsigned char*a=d;while(n--)*a++=(unsigned char)c;return d;}
extern void probe_trig(void*,double,unsigned*);
__asm__(".text\n.globl _probe_trig\n_probe_trig:\n"
 "pushl %ebp\nmovl %esp,%ebp\npushl %ebx\npushl %esi\npushl %edi\n"
 "movl 20(%ebp),%edi\nmovl 8(%ebp),%esi\n"
 "fninit\nsubl $4,%esp\nmovw $0x027f,(%esp)\nfldcw (%esp)\naddl $4,%esp\n"
 "fld1\nfldl 12(%ebp)\nfnstsw %ax\nmovzwl %ax,%eax\nmovl %eax,0(%edi)\nfnstcw 4(%edi)\nmovl %esp,8(%edi)\n"
 "call *%esi\nmovl %esp,12(%edi)\nfnstsw %ax\nmovzwl %ax,%eax\nmovl %eax,28(%edi)\nfnstcw 32(%edi)\n"
 "fstpt 56(%edi)\nfldt 56(%edi)\nfstps 36(%edi)\nfstps 40(%edi)\n"
 "popl %edi\npopl %esi\npopl %ebx\npopl %ebp\nret\n");
#define COUNT 500000u
static unsigned rows[COUNT*8u];
static unsigned state=0x2545F491u;
static unsigned next32(void){state^=state<<13;state^=state>>17;state^=state<<5;return state;}
static double next_input(unsigned i){
 static const double specials[]={0.0,-0.0,1.5707963267948966,3.141592653589793,-1.5707963267948966,6.283185307179586,0.7853981633974483,1e-10,-1e-10,25.0};
 if(i<sizeof specials/sizeof *specials)return specials[i];
 volatile double value;
 if(i&1){volatile float degrees=(float)((double)next32()/4294967296.0*1440.0-720.0);value=(double)degrees*0.017453292519943295;}
 else{unsigned a=next32()>>5,b=next32()>>6;value=(a*67108864.0+b)/9007199254740992.0*50.26548245743669-25.132741228718345;}
 return value;
}
void probe_entry(void){
 char path[1024];DWORD n=GetModuleFileNameA(0,path,sizeof path);if(!n||n>=sizeof path)ExitProcess(91);
 while(n&&path[n-1]!='\\'&&path[n-1]!='/')n--;memcpy(path+n,"vc90.manifest",14);
 ACTCTXA a={sizeof a};a.lpSource=path;HANDLE context=CreateActCtxA(&a);ULONG_PTR cookie;
 if(context==INVALID_HANDLE_VALUE||!ActivateActCtx(context,&cookie))ExitProcess(92);
 HMODULE crt=LoadLibraryA("C:\\Windows\\WinSxS\\x86_microsoft.vc90.crt_1fc8b3b9a1e18e3b_9.0.30729.9635_none_508ff82ebcbafee0\\msvcr90.dll");
 if(!crt)ExitProcess(93);
 void*functions[2]={GetProcAddress(crt,"_CIsin"),GetProcAddress(crt,"_CIcos")};if(!functions[0]||!functions[1])ExitProcess(94);
 for(unsigned i=0;i<COUNT;i++){
  union{double d;unsigned u[2];}input;input.d=next_input(i);unsigned *row=rows+i*8u;row[0]=input.u[0];row[1]=input.u[1];
  for(unsigned kind=0;kind<2;kind++){
   unsigned r[20]={0};probe_trig(functions[kind],input.d,r);
   if((r[0]>>11&7)!=6||(r[7]>>11&7)!=6||r[1]!=0x27f||r[8]!=0x27f||r[2]!=r[3]||r[10]!=0x3f800000)ExitProcess(95);
   row[2+3*kind]=r[14];row[3+3*kind]=r[15];row[4+3*kind]=r[16]&65535u;
  }
 }
 DWORD wrote=0,total=0;HANDLE out=GetStdHandle(STD_OUTPUT_HANDLE);
 while(total<sizeof rows){if(!WriteFile(out,(const char*)rows+total,sizeof rows-total,&wrote,0)||!wrote)ExitProcess(96);total+=wrote;}
 ExitProcess(0);
}
'''


def wsl(path):
    return "//wsl.localhost/Ubuntu" + str(path)


def main():
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    (out / "probe.c").write_text(SOURCE)
    shutil.copy(SUPPORT / "vc90.manifest", out / "vc90.manifest")
    for command in (
        [GCC, "-m32", "-O1", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
         "-fno-asynchronous-unwind-tables", "-c", wsl(out / "probe.c"), "-o", wsl(out / "probe.o")],
        ["ld", "-mi386pe", "--entry", "_probe_entry", "--subsystem", "console", "--image-base", "0x10000000",
         "-o", str(out / "probe.exe"), str(out / "probe.o"), str(SUPPORT / "kernel32.a")],
    ):
        done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        if done.returncode:
            raise SystemExit(f"{command[0]} failed {done.returncode}: {done.stderr}")
    with open(out / "rows.bin", "wb") as sink:
        done = subprocess.run([str(out / "probe.exe")], stdin=subprocess.DEVNULL, stdout=sink,
                              stderr=subprocess.PIPE, timeout=500)
    if done.returncode:
        raise SystemExit(f"probe failed {done.returncode}: {done.stderr!r}")
    data = (out / "rows.bin").read_bytes()
    if len(data) != COUNT * 32:
        raise SystemExit(f"unexpected capture size {len(data)}")
    mismatches, examples, outside = {"sin": 0, "cos": 0}, [], 0
    for i in range(COUNT):
        words = struct.unpack_from("<8I", data, i * 32)
        bits = words[1] << 32 | words[0]
        value = struct.unpack("<d", struct.pack("<Q", bits))[0]
        outside += abs(value) > LIMIT
        for offset, name, fn in ((2, "sin", math.sin), (5, "cos", math.cos)):
            measured = (words[offset + 1] << 32 | words[offset], words[offset + 2])
            expected = extended(struct.unpack("<Q", struct.pack("<d", fn(value)))[0])
            if measured != expected:
                mismatches[name] += 1
                if len(examples) < 20:
                    examples.append(dict(name=name, input="%016x" % bits, measured="%016x:%04x" % measured,
                                         libm="%016x:%04x" % expected))
    manifest = dict(functions=["_CIsin", "_CIcos"], dll="msvcr90.dll", version="9.0.30729.9635", inputs=COUNT,
                    domain="half float32 degrees in [-720,720] times the degree factor; half doubles in [-8pi,8pi]; ten specials",
                    control_word="0x27f", rows_sha256=hashlib.sha256(data).hexdigest(),
                    probe_sha256=hashlib.sha256((out / "probe.exe").read_bytes()).hexdigest(),
                    host_libc=" ".join(platform.libc_ver()), host_machine=platform.machine(),
                    outside_limit=outside, mismatches=mismatches, examples=examples)
    (ROOT / "manifests/windows/crt_trig_random_windows_reference.json").write_text(json.dumps(manifest, indent=1) + "\n")
    print(json.dumps({k: manifest[k] for k in ("inputs", "host_libc", "outside_limit", "mismatches", "examples")}))


if __name__ == "__main__":
    main()
