#!/usr/bin/env python3
"""Measure D3DXMatrixOrthoRH on the real 32-bit DLL through WSL interop.

Run from the repository root with an output directory (new) as the only argument.
Writes manifests/windows/d3dx_ortho_windows_reference.json: a digest of the inputs and outputs
of COUNT random (w, h, zn, zf) (the word generator of capture_d3dx_rotation.py; a quarter of
the cases use a 640x480 view) whose results are all finite, and how many are not, which
tests/recomp/d3dx_ortho_probe.c reproduces.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
GCC = "/mnt/c/msys64/ucrt64/bin/gcc.exe"
KERNEL = ROOT / "build/fixtures/phase52/inverse/windows-x86/kernel32.a"
SEED, COUNT = 0x4f525448, 65536
SOURCE = r'''#include <windows.h>
extern void call5(FARPROC f,void *a,unsigned b,unsigned c,unsigned d,unsigned e,unsigned *abi);
__asm__(".text\n.globl _call5\n_call5:\npushl %ebp\nmovl %esp,%ebp\npushl %edi\n"
 "movl 32(%ebp),%edi\nmovl %esp,0(%edi)\nfnstcw 20(%edi)\n"
 "pushl 28(%ebp)\npushl 24(%ebp)\npushl 20(%ebp)\npushl 16(%ebp)\npushl 12(%ebp)\ncall *8(%ebp)\n"
 "movl %esp,4(%edi)\nmovl %eax,8(%edi)\nfnstcw 24(%edi)\n"
 "movl -4(%ebp),%edi\nleave\nret\n");
static char output[4096];static unsigned used;
static void append(const char *s){while(*s)output[used++]=*s++;}
static void hex(unsigned v){const char *d="0123456789abcdef";append("\"");for(int s=28;s>=0;s-=4)output[used++]=d[(v>>s)&15];append("\"");}
static unsigned state=SEED_VALUE;
static unsigned next(void){unsigned x=state;x^=x<<13;x^=x>>17;x^=x<<5;state=x;return x;}
static unsigned word(void){unsigned k=next()&7,v=next();if(k==0)return v&0x80000000u;if(k==1)return v&0x807fffffu;return (v&0x807fffffu)|((100+next()%57)<<23);}
static unsigned long long fnv=0xcbf29ce484222325ull;
static void mix(const unsigned *w,unsigned n){for(unsigned i=0;i<n;i++)for(unsigned b=0;b<4;b++){fnv^=(w[i]>>(8*b))&255;fnv*=0x100000001b3ull;}}
void probe_entry(void){
 HMODULE dll=LoadLibraryA("C:\\Windows\\SysWOW64\\d3dx9_40.dll");
 FARPROC f=dll?GetProcAddress(dll,"D3DXMatrixOrthoRH"):0;if(!f)ExitProcess(90);
 unsigned short cw=0x27f;__asm__ volatile("fldcw %0"::"m"(cw));
 unsigned cw_bad=0,branch[4]={0,0,0,0};
 for(unsigned c=0;c<COUNT_VALUE;c++){
  unsigned v[4],box[18],abi[9]={0};
  const unsigned fixed_view=(next()&3)==0;
  for(unsigned i=0;i<4;i++)v[i]=word();
  if(fixed_view){v[0]=0x44200000u;v[1]=0x43f00000u;}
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
 }
 append("{\"control_stable\":");append(cw_bad?"false":"true");
 append(",\"digest\":[");hex((unsigned)(fnv>>32));append(",");hex((unsigned)fnv);append("]");
 append(",\"non_finite_cases\":");hex(branch[2]);append("}\n");
 unsigned routine=0x200586u;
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
    first, second = done.stdout.splitlines()
    result = json.loads(first)
    result["non_finite_cases"] = int(result["non_finite_cases"], 16)
    routine = int(json.loads(second)["routine_rva"], 16)
    result.update(seed=hex(SEED), count=COUNT, generator="per case: one word picks a 640x480 view when its low two bits are 0; four words w, h, zn, zf (as in capture_d3dx_rotation.py)",
                  source_sha256=hashlib.sha256(source.encode()).hexdigest(),
                  probe_sha256=hashlib.sha256((out / "probe.exe").read_bytes()).hexdigest())
    dll = Path("/mnt/c/Windows/SysWOW64/d3dx9_40.dll")
    reference = dict(function="D3DXMatrixOrthoRH", dll="d3dx9_40.dll",
                     dll_sha256=hashlib.sha256(dll.read_bytes()).hexdigest(),
                     selected_routine="x87 at RVA 0x%x (no CPU dispatch)" % routine, random_differential=result)
    (ROOT / "manifests/windows/d3dx_ortho_windows_reference.json").write_text(json.dumps(reference, indent=2) + "\n")
    print(json.dumps(reference, indent=2))


if __name__ == "__main__":
    main()
