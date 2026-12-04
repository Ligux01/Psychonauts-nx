#!/usr/bin/env python3
"""Measure D3DXQuaternionMultiply on the real 32-bit DLL through WSL interop.

Run from the repository root with an output directory (new) as the only argument. Writes
manifests/windows/d3dx_quaternion_multiply_reference.json: the routine the DLL selects on this
CPU (its dispatch slot at RVA 0x3F8098), a digest of the inputs and outputs of COUNT random
(q1, q2) pairs (the word generator of capture_d3dx_rotation.py) whose results are all finite,
how many are not, and the first 64 cases in full, which tests/recomp/d3dx_quatmul_probe.c
reproduces.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
GCC = "/mnt/c/msys64/ucrt64/bin/gcc.exe"
KERNEL = ROOT / "build/fixtures/phase52/inverse/windows-x86/kernel32.a"
SEED, COUNT = 0x514d554c, 65536
SOURCE = r'''#include <windows.h>
extern void call3(FARPROC f,void *a,const void *b,const void *c,unsigned *abi);
__asm__(".text\n.globl _call3\n_call3:\npushl %ebp\nmovl %esp,%ebp\npushl %edi\n"
 "movl 24(%ebp),%edi\nmovl %esp,0(%edi)\nfnstcw 20(%edi)\n"
 "pushl 20(%ebp)\npushl 16(%ebp)\npushl 12(%ebp)\ncall *8(%ebp)\n"
 "movl %esp,4(%edi)\nmovl %eax,8(%edi)\nfnstcw 24(%edi)\n"
 "movl -4(%ebp),%edi\nleave\nret\n");
static char output[65536];static unsigned used;
static void append(const char *s){while(*s)output[used++]=*s++;}
static void hex(unsigned v){const char *d="0123456789abcdef";append("\"");for(int s=28;s>=0;s-=4)output[used++]=d[(v>>s)&15];append("\"");}
static unsigned state=SEED_VALUE;
static unsigned next(void){unsigned x=state;x^=x<<13;x^=x>>17;x^=x<<5;state=x;return x;}
static unsigned word(void){unsigned k=next()&7,v=next();if(k==0)return v&0x80000000u;if(k==1)return v&0x807fffffu;return (v&0x807fffffu)|((100+next()%57)<<23);}
static unsigned long long fnv=0xcbf29ce484222325ull;
static void mix(const unsigned *w,unsigned n){for(unsigned i=0;i<n;i++)for(unsigned b=0;b<4;b++){fnv^=(w[i]>>(8*b))&255;fnv*=0x100000001b3ull;}}
void probe_entry(void){
 HMODULE dll=LoadLibraryA("C:\\Windows\\SysWOW64\\d3dx9_40.dll");
 FARPROC f=dll?GetProcAddress(dll,"D3DXQuaternionMultiply"):0;if(!f)ExitProcess(90);
 unsigned short cw=0x27f;__asm__ volatile("fldcw %0"::"m"(cw));
 unsigned cw_bad=0,non_finite=0;
 for(unsigned c=0;c<COUNT_VALUE;c++){
  unsigned a[4],b[4],sa[4],sb[4],box[6],abi[9]={0};
  for(unsigned i=0;i<4;i++)sa[i]=a[i]=word();
  for(unsigned i=0;i<4;i++)sb[i]=b[i]=word();
  for(unsigned i=0;i<6;i++)box[i]=0x7f13579bu+i;
  call3(f,box+1,a,b,abi);
  if(abi[0]!=abi[1]||abi[2]!=(unsigned)(box+1))ExitProcess(91);
  if(box[0]!=0x7f13579bu||box[5]!=0x7f1357a0u)ExitProcess(92);
  for(unsigned i=0;i<4;i++)if(a[i]!=sa[i]||b[i]!=sb[i])ExitProcess(93);
  if(abi[5]!=0x27f||abi[6]!=0x27f)cw_bad=1;
  unsigned finite=1;for(unsigned i=1;i<=4;i++)if((box[i]&0x7f800000u)==0x7f800000u)finite=0;
  if(finite){mix(a,4);mix(b,4);mix(box+1,4);}else non_finite++;
  if(c<64){append(c?",":"{\"samples\":[");append("[");for(unsigned i=0;i<4;i++){hex(a[i]);append(",");}
   for(unsigned i=0;i<4;i++){hex(b[i]);append(",");}for(unsigned i=1;i<=4;i++){hex(box[i]);if(i<4)append(",");}append("]");}
  if(c==63)append("]}\n");
 }
 append("{\"control_stable\":");append(cw_bad?"false":"true");
 append(",\"digest\":[");hex((unsigned)(fnv>>32));append(",");hex((unsigned)fnv);append("]");
 append(",\"non_finite_cases\":");hex(non_finite);append("}\n");
 unsigned routine=*(unsigned *)((char *)dll+0x3f8098)-(unsigned)dll;
 append("{\"routine_rva\":");hex(routine);append("}\n");
 FreeLibrary(dll);DWORD n;
 if(!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),output,used,&n,0)||n!=used)ExitProcess(96);
 ExitProcess(0);
}
'''


def wsl(path):
    return "//wsl.localhost/Ubuntu" + str(path)


def main():
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True)
    source = SOURCE.replace("SEED_VALUE", "0x%xu" % SEED).replace("COUNT_VALUE", "%du" % COUNT)
    (out / "probe.c").write_text(source)
    for command in (
        [GCC, "-m32", "-O1", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
         "-fno-asynchronous-unwind-tables", "-c", wsl(out / "probe.c"), "-o", wsl(out / "probe.o")],
        ["ld", "-mi386pe", "--entry", "_probe_entry", "--subsystem", "console", "--image-base",
         "0x10000000", "-o", str(out / "probe.exe"), str(out / "probe.o"), str(KERNEL)],
        [str(out / "probe.exe")],
    ):
        done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300)
        if done.returncode:
            raise SystemExit(f"{command[0]} failed {done.returncode}: {done.stderr}")
    samples, first, second = done.stdout.splitlines()
    result = json.loads(first)
    result["samples"] = json.loads(samples)["samples"]
    result["non_finite_cases"] = int(result["non_finite_cases"], 16)
    routine = int(json.loads(second)["routine_rva"], 16)
    result.update(seed=hex(SEED), count=COUNT, generator="xorshift32 words as in capture_d3dx_rotation.py; four for q1, then four for q2",
                  source_sha256=hashlib.sha256(source.encode()).hexdigest(),
                  probe_sha256=hashlib.sha256((out / "probe.exe").read_bytes()).hexdigest())
    dll = Path("/mnt/c/Windows/SysWOW64/d3dx9_40.dll")
    reference = dict(function="D3DXQuaternionMultiply", dll="d3dx9_40.dll",
                     dll_sha256=hashlib.sha256(dll.read_bytes()).hexdigest(),
                     selected_routine="RVA 0x%x on the capture CPU" % routine, random_differential=result)
    (ROOT / "manifests/windows/d3dx_quaternion_multiply_reference.json").write_text(json.dumps(reference, indent=2) + "\n")
    print(json.dumps(reference, indent=2))


if __name__ == "__main__":
    main()
