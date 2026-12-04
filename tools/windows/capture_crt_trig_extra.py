#!/usr/bin/env python3
"""Capture real VC90 _CIsin/_CIcos for reached radians given as double bits.

Run from the repository root: capture_crt_trig_extra.py OUT BITS [BITS ...]
Merges rows into manifests/windows/crt_trig_extra_windows_reference.json.
"""
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
GCC = "/mnt/c/msys64/ucrt64/bin/gcc.exe"
SUPPORT = Path(__file__).resolve().parents[2] / ("build/fixtures/phase49/windows-trig-tan")
MANIFEST = ROOT / "manifests/windows/crt_trig_extra_windows_reference.json"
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
static const unsigned inputs[][2]={INPUT_ROWS};
static unsigned rows[sizeof inputs/sizeof *inputs*6u];
void probe_entry(void){
 char path[1024];DWORD n=GetModuleFileNameA(0,path,sizeof path);if(!n||n>=sizeof path)ExitProcess(91);
 while(n&&path[n-1]!='\\'&&path[n-1]!='/')n--;memcpy(path+n,"vc90.manifest",14);
 ACTCTXA a={sizeof a};a.lpSource=path;HANDLE context=CreateActCtxA(&a);ULONG_PTR cookie;
 if(context==INVALID_HANDLE_VALUE||!ActivateActCtx(context,&cookie))ExitProcess(92);
 HMODULE crt=LoadLibraryA("C:\\Windows\\WinSxS\\x86_microsoft.vc90.crt_1fc8b3b9a1e18e3b_9.0.30729.9635_none_508ff82ebcbafee0\\msvcr90.dll");
 if(!crt)ExitProcess(93);
 void*functions[2]={GetProcAddress(crt,"_CIsin"),GetProcAddress(crt,"_CIcos")};if(!functions[0]||!functions[1])ExitProcess(94);
 for(unsigned i=0;i<sizeof inputs/sizeof *inputs;i++){
  union{double d;unsigned u[2];}input;input.u[0]=inputs[i][0];input.u[1]=inputs[i][1];
  for(unsigned kind=0;kind<2;kind++){
   unsigned r[20]={0};probe_trig(functions[kind],input.d,r);
   if((r[0]>>11&7)!=6||(r[7]>>11&7)!=6||r[1]!=0x27f||r[8]!=0x27f||r[2]!=r[3]||r[10]!=0x3f800000)ExitProcess(95);
   rows[i*6u+3u*kind]=r[14];rows[i*6u+1u+3u*kind]=r[15];rows[i*6u+2u+3u*kind]=r[16]&65535u;
  }
 }
 DWORD wrote=0,total=0;HANDLE out=GetStdHandle(STD_OUTPUT_HANDLE);
 while(total<sizeof rows){if(!WriteFile(out,(const char*)rows+total,sizeof rows-total,&wrote,0)||!wrote)ExitProcess(96);total+=wrote;}
 ExitProcess(0);
}
'''


def wsl(path):
    return "//wsl.localhost/Ubuntu" + str(path)


def to_double(mantissa, sign_exponent):
    """Exact IEEE double bits for a captured extended value, or an error if it is not one."""
    sign = sign_exponent >> 15
    exponent = sign_exponent & 0x7fff
    if not mantissa and not exponent:
        return sign << 63
    if not mantissa >> 63 or mantissa & 0x7ff or not 0 < exponent - 16383 + 1023 < 2047:
        raise SystemExit("captured result is not an exact normal double")
    return sign << 63 | (exponent - 16383 + 1023) << 52 | (mantissa >> 11) & ((1 << 52) - 1)


def main():
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    known = json.loads(MANIFEST.read_text())["rows"] if MANIFEST.exists() else []
    have = {row["input"] for row in known}
    requested = []
    for word in sys.argv[2:]:
        requested += Path(word[1:]).read_text().split() if word.startswith("@") else [word]
    new = sorted({word.lower().rjust(16, "0") for word in requested} - have)
    if not new:
        raise SystemExit("no new inputs")
    values = [int(word, 16) for word in new]
    rows = ",".join("{0x%xu,0x%xu}" % (v & 0xffffffff, v >> 32) for v in values)
    (out / "probe.c").write_text(SOURCE.replace("INPUT_ROWS", rows))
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
    done = subprocess.run([str(out / "probe.exe")], stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
    if done.returncode or len(done.stdout) != 24 * len(values):
        raise SystemExit(f"probe failed {done.returncode} ({len(done.stdout)} bytes)")
    for index, word in enumerate(new):
        r = struct.unpack_from("<6I", done.stdout, index * 24)
        known.append(dict(input=word, sin="%016x" % to_double(r[1] << 32 | r[0], r[2]),
                          cos="%016x" % to_double(r[4] << 32 | r[3], r[5])))
    MANIFEST.write_text(json.dumps(dict(functions=["_CIsin", "_CIcos"], dll="msvcr90.dll", version="9.0.30729.9635",
                                        control_word="0x27f", last_probe_sha256=hashlib.sha256((out / "probe.exe").read_bytes()).hexdigest(),
                                        rows=known), indent=1) + "\n")
    print(len(known), "trig rows")


if __name__ == "__main__":
    main()
