#!/usr/bin/env python3
"""Measure D3DXVec4Transform on the real 32-bit DLL through WSL interop.

Run from the repository root with the output directory as the only argument.
Reached camera vectors come from the Phase 53 capture; the random differential
shares its generator with tools/graphics/d3dx_vector.py and tests/recomp.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

GCC = "/mnt/c/msys64/ucrt64/bin/gcc.exe"
SEED, COUNT = 0x50534e58, 16384
SOURCE = r'''#include <windows.h>
extern void call3(FARPROC f,void *a,void *b,const void *c,unsigned *abi);
__asm__(".text\n.globl _call3\n_call3:\npushl %ebp\nmovl %esp,%ebp\npushl %edi\n"
 "movl 24(%ebp),%edi\nmovl %esp,0(%edi)\nfnstcw 20(%edi)\nstmxcsr 28(%edi)\n"
 "pushl 20(%ebp)\npushl 16(%ebp)\npushl 12(%ebp)\ncall *8(%ebp)\n"
 "movl %esp,4(%edi)\nmovl %eax,8(%edi)\nfnstcw 24(%edi)\nstmxcsr 32(%edi)\n"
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
 FARPROC f=dll?GetProcAddress(dll,"D3DXVec4Transform"):0;if(!f)ExitProcess(90);
 unsigned mxor=0,cw_bad=0;
 for(unsigned c=0;c<COUNT_VALUE;c++){
  unsigned w[20],saved[20],box[6],abi[9]={0};
  for(unsigned i=0;i<20;i++)saved[i]=w[i]=word();
  for(unsigned i=0;i<6;i++)box[i]=0x7f13579bu+i;
  call3(f,box+1,w,w+4,abi);
  if(abi[0]!=abi[1]||abi[2]!=(unsigned)(box+1))ExitProcess(91);
  if(box[0]!=0x7f13579bu||box[5]!=0x7f1357a0u)ExitProcess(92);
  for(unsigned i=0;i<20;i++)if(w[i]!=saved[i])ExitProcess(93);
  if(abi[5]!=0x27f||abi[6]!=0x27f)cw_bad=1;
  mxor|=abi[8];
  mix(w,20);mix(box+1,4);
  unsigned alias[4]={w[0],w[1],w[2],w[3]};
  call3(f,alias,alias,w+4,abi);
  for(unsigned i=0;i<4;i++)if(alias[i]!=box[1+i])ExitProcess(94);
 }
 append("{\"mxcsr_or\":");hex(mxor);append(",\"control_stable\":");append(cw_bad?"false":"true");
 append(",\"digest\":[");hex((unsigned)(fnv>>32));append(",");hex((unsigned)fnv);append("]}\n");
 FreeLibrary(dll);DWORD n;
 if(!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),output,used,&n,0)||n!=used)ExitProcess(96);
 ExitProcess(0);
}
'''


def wsl(path):
    return "//wsl.localhost/Ubuntu" + str(path)


def main():
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True, exist_ok=False)
    source = SOURCE.replace("SEED_VALUE", "0x%xu" % SEED).replace("COUNT_VALUE", "%du" % COUNT)
    (out / "probe.c").write_text(source)
    kernel = Path(__file__).resolve().parents[2] / ("build/fixtures/phase52/inverse/windows-x86/kernel32.a")
    commands = [
        [GCC, "-m32", "-O1", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
         "-fno-asynchronous-unwind-tables", "-c", wsl(out / "probe.c"), "-o", wsl(out / "probe.o")],
        ["ld", "-mi386pe", "--entry", "_probe_entry", "--subsystem", "console", "--image-base",
         "0x10000000", "-o", str(out / "probe.exe"), str(out / "probe.o"), str(kernel)],
        [str(out / "probe.exe")],
    ]
    for command in commands:
        done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        if done.returncode:
            raise SystemExit(f"{command[0]} failed {done.returncode}: {done.stderr}")
    result = json.loads(done.stdout)
    result.update(seed=hex(SEED), count=COUNT, generator="xorshift32; see tools/graphics/d3dx_vector.py",
                  source_sha256=hashlib.sha256(source.encode()).hexdigest(),
                  probe_sha256=hashlib.sha256((out / "probe.exe").read_bytes()).hexdigest())
    (out / "capture.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
