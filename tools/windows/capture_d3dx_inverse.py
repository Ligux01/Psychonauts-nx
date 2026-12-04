#!/usr/bin/env python3
"""Measure D3DXMatrixInverse on the real 32-bit DLL through WSL interop.

Run from the repository root with the output directory as the only argument.
Reached camera inputs are recorded exactly; the random differential shares its
generator with tools/graphics/d3dx_vector.py and uses a DLL-side admission predicate that
tests replay, so a wrong determinant changes the digest.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

GCC = "/mnt/c/msys64/ucrt64/bin/gcc.exe"
SEED, COUNT = 0x494e5645, 4096
REACHED = ["bf7fffff", "00000000", "00000000", "00000000", "00000000", "3f7ffffe", "80000000", "00000000",
           "00000000", "00000000", "3f7fffff", "00000000", "00000000", "00000000", "00000000", "3f800000"]
SOURCE = r'''#include <windows.h>
extern void *call3(FARPROC f,void *a,void *b,const void *c,unsigned *abi);
__asm__(".text\n.globl _call3\n_call3:\npushl %ebp\nmovl %esp,%ebp\npushl %edi\n"
 "movl 24(%ebp),%edi\nmovl %esp,0(%edi)\nfnstcw 20(%edi)\nstmxcsr 28(%edi)\n"
 "pushl 20(%ebp)\npushl 16(%ebp)\npushl 12(%ebp)\ncall *8(%ebp)\n"
 "movl %esp,4(%edi)\nmovl %eax,8(%edi)\nfnstcw 24(%edi)\nstmxcsr 32(%edi)\n"
 "movl -4(%ebp),%edi\nleave\nret\n");
static char output[8192];static unsigned used;
static void append(const char *s){while(*s)output[used++]=*s++;}
static void hex(unsigned v){const char *d="0123456789abcdef";append("\"");for(int s=28;s>=0;s-=4)output[used++]=d[(v>>s)&15];append("\"");}
static void words(const unsigned *v,unsigned n){append("[");for(unsigned i=0;i<n;i++){if(i)append(",");hex(v[i]);}append("]");}
static unsigned state=SEED_VALUE;
static unsigned next(void){unsigned x=state;x^=x<<13;x^=x>>17;x^=x<<5;state=x;return x;}
static unsigned word(void){unsigned k=next()&7,v=next();if(k==0)return v&0x80000000u;if(k==1)return v&0x807fffffu;return (v&0x807fffffu)|((100+next()%57)<<23);}
static unsigned long long fnv=0xcbf29ce484222325ull;
static void mix(const unsigned *w,unsigned n){for(unsigned i=0;i<n;i++)for(unsigned b=0;b<4;b++){fnv^=(w[i]>>(8*b))&255;fnv*=0x100000001b3ull;}}
static int finite(unsigned w){return (w&0x7f800000u)!=0x7f800000u;}
void probe_entry(void){
 HMODULE dll=LoadLibraryA("C:\\Windows\\SysWOW64\\d3dx9_40.dll");
 FARPROC f=dll?GetProcAddress(dll,"D3DXMatrixInverse"):0;if(!f)ExitProcess(90);
 unsigned reached[16]={REACHED_WORDS},box[18],det[3]={0x12345678u,0,0x98765432u},abi[9]={0};
 for(unsigned i=0;i<18;i++)box[i]=0x7f13579bu+i;
 void *r=call3(f,box+1,det+1,reached,abi);
 if(r!=box+1||abi[0]!=abi[1]||box[0]!=0x7f13579bu||box[17]!=0x7f1357acu||det[0]!=0x12345678u||det[2]!=0x98765432u)ExitProcess(91);
 append("{\"reached\":{\"input_u32\":");words(reached,16);append(",\"matrix_u32\":");words(box+1,16);
 append(",\"determinant_u32\":");hex(det[1]);append(",\"mxcsr_before_after\":");words(abi+7,2);append("}");
 unsigned mixed=0,skipped=0;
 for(unsigned c=0;c<COUNT_VALUE;c++){
  unsigned w[16],saved[16],out[16],d=0;
  for(unsigned i=0;i<16;i++)saved[i]=w[i]=word();
  void *ret=call3(f,out,&d,w,abi);
  for(unsigned i=0;i<16;i++)if(w[i]!=saved[i])ExitProcess(93);
  unsigned e=(d>>23)&255u,admitted=ret&&e>=1u&&e<=250u&&finite(d);
  if(admitted)for(unsigned i=0;i<16;i++)if(!finite(out[i]))admitted=0;
  if(!admitted){skipped++;continue;}
  mix(w,16);mix(out,16);mix(&d,1);mixed++;
 }
 append(",\"mixed\":");hex(mixed);append(",\"skipped\":");hex(skipped);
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
    source = (SOURCE.replace("SEED_VALUE", "0x%xu" % SEED).replace("COUNT_VALUE", "%du" % COUNT)
              .replace("REACHED_WORDS", ",".join("0x%su" % word for word in REACHED)))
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
    result.update(seed=hex(SEED), count=COUNT, mixed=int(result["mixed"], 16), skipped=int(result["skipped"], 16),
                  source_sha256=hashlib.sha256(source.encode()).hexdigest(),
                  probe_sha256=hashlib.sha256((out / "probe.exe").read_bytes()).hexdigest())
    (out / "capture.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
