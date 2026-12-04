#!/usr/bin/env python3
"""Measure D3DXMatrixPerspectiveFovRH on the real 32-bit DLL through WSL interop.

Run from the repository root with an output directory (new) as the only argument.
Writes manifests/windows/d3dx_perspective_windows_reference.json: a digest of the inputs and
outputs of COUNT random (fovy, aspect, zn, zf) whose results are all finite, how many are not,
and the first 64 cases in full, which tests/recomp/d3dx_perspective_probe.c reproduces. Half
of the cases are camera-like, made from integer bits only so both probes draw the same floats:
fovy in [2^-5, 2), aspect in [0.25, 4), zn in [2^-10, 2^7), zf 2^1 to 2^20 times zn (random
mantissas); the other half use the word generator of capture_d3dx_rotation.py.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
GCC = "/mnt/c/msys64/ucrt64/bin/gcc.exe"
KERNEL = ROOT / "build/fixtures/phase52/inverse/windows-x86/kernel32.a"
SEED, COUNT = 0x50455253, 65536
SOURCE = r'''#include <windows.h>
extern void call5(FARPROC f,void *a,unsigned b,unsigned c,unsigned d,unsigned e,unsigned *abi);
__asm__(".text\n.globl _call5\n_call5:\npushl %ebp\nmovl %esp,%ebp\npushl %edi\n"
 "movl 32(%ebp),%edi\nmovl %esp,0(%edi)\nfnstcw 20(%edi)\n"
 "pushl 28(%ebp)\npushl 24(%ebp)\npushl 20(%ebp)\npushl 16(%ebp)\npushl 12(%ebp)\ncall *8(%ebp)\n"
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
 FARPROC f=dll?GetProcAddress(dll,"D3DXMatrixPerspectiveFovRH"):0;if(!f)ExitProcess(90);
 unsigned short cw=0x27f;__asm__ volatile("fldcw %0"::"m"(cw));
 unsigned cw_bad=0,branch[4]={0,0,0,0};
 for(unsigned c=0;c<COUNT_VALUE;c++){
  unsigned v[4],box[18],abi[9]={0};
  if(next()&1){
   v[0]=(next()&0x7fffffu)|((122u+next()%6u)<<23);v[1]=(next()&0x7fffffu)|((125u+next()%4u)<<23);
   v[2]=(next()&0x7fffffu)|((117u+next()%17u)<<23);v[3]=(next()&0x7fffffu)|(((v[2]>>23)+1u+next()%20u)<<23);
  } else for(unsigned i=0;i<4;i++)v[i]=word();
  for(unsigned i=0;i<18;i++)box[i]=0x7f13579bu+i;
  call5(f,box+1,v[0],v[1],v[2],v[3],abi);
  if(abi[0]!=abi[1]||abi[2]!=(unsigned)(box+1))ExitProcess(91);
  if(box[0]!=0x7f13579bu||box[17]!=0x7f1357acu)ExitProcess(92);
  if(abi[5]!=0x27f||abi[6]!=0x27f)cw_bad=1;
  /* Only cases with finite results enter the digest (the runtime refuses the others, and NaN
     bit patterns differ between host ISAs); the rest are counted. */
  unsigned finite=1;for(unsigned i=1;i<=16;i++)if((box[i]&0x7f800000u)==0x7f800000u)finite=0;
  branch[2+finite]++;
  if(finite){mix(v,4);mix(box+1,16);}
  if(c<64){append(c?",":"{\"samples\":[");append("[");for(unsigned i=0;i<4;i++){hex(v[i]);append(",");}
   for(unsigned i=1;i<=16;i++){hex(box[i]);if(i<16)append(",");}append("]");}
  if(c==63)append("]}\n");
 }
 append("{\"control_stable\":");append(cw_bad?"false":"true");
 append(",\"digest\":[");hex((unsigned)(fnv>>32));append(",");hex((unsigned)fnv);append("]");
 append(",\"non_finite_cases\":");hex(branch[2]);append("}\n");
 append("{}\n");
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
    result.update(seed=hex(SEED), count=COUNT, generator="per case: one word picks camera-like ranges when its low bit is 1 (see the module docstring), else four words fovy, aspect, zn, zf (as in capture_d3dx_rotation.py)",
                  source_sha256=hashlib.sha256(source.encode()).hexdigest(),
                  probe_sha256=hashlib.sha256((out / "probe.exe").read_bytes()).hexdigest())
    dll = Path("/mnt/c/Windows/SysWOW64/d3dx9_40.dll")
    reference = dict(function="D3DXMatrixPerspectiveFovRH", dll="d3dx9_40.dll",
                     dll_sha256=hashlib.sha256(dll.read_bytes()).hexdigest(),
                     random_differential=result)
    (ROOT / "manifests/windows/d3dx_perspective_windows_reference.json").write_text(json.dumps(reference, indent=2) + "\n")
    print(json.dumps(reference, indent=2))


if __name__ == "__main__":
    main()
