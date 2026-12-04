#!/usr/bin/env python3
"""Capture real VC90 _CIatan2 for reached single-precision (y, x) pairs.

Run from the repository root: capture_crt_atan2.py OUT Y:X [Y:X ...]
Pairs are float32 words in hex. Writes manifests/windows/crt_atan2_windows_reference.json.
"""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
GCC = "/mnt/c/msys64/ucrt64/bin/gcc.exe"
SUPPORT = Path(__file__).resolve().parents[2] / ("build/fixtures/phase49/windows-trig-tan")
SOURCE = r'''#include <windows.h>
void *memcpy(void*d,const void*s,size_t n){unsigned char*a=d;const unsigned char*b=s;while(n--)*a++=*b++;return d;}
void *memset(void*d,int c,size_t n){unsigned char*a=d;while(n--)*a++=(unsigned char)c;return d;}
static char output[65536];static unsigned used;
static void str(const char*s){while(*s)output[used++]=*s++;}
static void hex(unsigned v){static const char d[]="0123456789abcdef";str("\"");for(int i=7;i>=0;i--)output[used++]=d[(v>>(4*i))&15];str("\"");}
extern void probe(void*,unsigned,unsigned,unsigned*);
__asm__(".text\n.globl _probe\n_probe:\npushl %ebp\nmovl %esp,%ebp\npushl %ebx\npushl %esi\npushl %edi\n"
 "movl 20(%ebp),%edi\nmovl 8(%ebp),%esi\n"
 "fninit\nsubl $4,%esp\nmovw $0x027f,(%esp)\nfldcw (%esp)\naddl $4,%esp\n"
 "fld1\nflds 12(%ebp)\nflds 16(%ebp)\nfnstsw %ax\nmovzwl %ax,%eax\nmovl %eax,0(%edi)\nfnstcw 4(%edi)\nmovl %esp,8(%edi)\n"
 "call *%esi\nmovl %esp,12(%edi)\nfnstsw %ax\nmovzwl %ax,%eax\nmovl %eax,28(%edi)\nfnstcw 32(%edi)\n"
 "fstpt 56(%edi)\nfstps 40(%edi)\n"
 "popl %edi\npopl %esi\npopl %ebx\npopl %ebp\nret\n");
static const unsigned inputs[][2]={INPUT_ROWS};
void probe_entry(void){
 char path[1024];DWORD n=GetModuleFileNameA(0,path,sizeof path);if(!n||n>=sizeof path)ExitProcess(91);
 while(n&&path[n-1]!='\\'&&path[n-1]!='/')n--;memcpy(path+n,"vc90.manifest",14);
 ACTCTXA a={sizeof a};a.lpSource=path;HANDLE context=CreateActCtxA(&a);ULONG_PTR cookie;
 if(context==INVALID_HANDLE_VALUE||!ActivateActCtx(context,&cookie))ExitProcess(92);
 HMODULE crt=LoadLibraryA("C:\\Windows\\WinSxS\\x86_microsoft.vc90.crt_1fc8b3b9a1e18e3b_9.0.30729.9635_none_508ff82ebcbafee0\\msvcr90.dll");
 if(!crt)ExitProcess(93);void*fn=GetProcAddress(crt,"_CIatan2");if(!fn)ExitProcess(94);
 str("[");
 for(unsigned i=0;i<sizeof inputs/sizeof *inputs;i++){
  unsigned r[20]={0};probe(fn,inputs[i][0],inputs[i][1],r);
  if((r[0]>>11&7)!=5||(r[7]>>11&7)!=6||r[1]!=0x27f||r[8]!=0x27f||r[2]!=r[3]||r[10]!=0x3f800000)ExitProcess(95);
  if(i)str(",");str("{\"y\":");hex(inputs[i][0]);str(",\"x\":");hex(inputs[i][1]);
  str(",\"extended_lo\":");hex(r[14]);str(",\"extended_hi\":");hex(r[15]);str(",\"extended_se\":");hex(r[16]&65535);str("}");
 }
 str("]\n");DWORD wrote;WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),output,used,&wrote,0);ExitProcess(0);
}
'''


def wsl(path):
    return "//wsl.localhost/Ubuntu" + str(path)


def main():
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    pairs = [tuple(int(word, 16) for word in arg.split(":")) for arg in sys.argv[2:]]
    source = SOURCE.replace("INPUT_ROWS", ",".join("{0x%xu,0x%xu}" % pair for pair in pairs))
    (out / "probe.c").write_text(source)
    shutil.copy(SUPPORT / "vc90.manifest", out / "vc90.manifest")
    commands = [
        [GCC, "-m32", "-O1", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
         "-fno-asynchronous-unwind-tables", "-c", wsl(out / "probe.c"), "-o", wsl(out / "probe.o")],
        ["ld", "-mi386pe", "--entry", "_probe_entry", "--subsystem", "console", "--image-base", "0x10000000",
         "-o", str(out / "probe.exe"), str(out / "probe.o"), str(SUPPORT / "kernel32.a")],
        [str(out / "probe.exe")],
    ]
    for command in commands:
        done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        if done.returncode:
            raise SystemExit(f"{command[0]} failed {done.returncode}: {done.stderr}")
    manifest = dict(function="_CIatan2", dll="msvcr90.dll", version="9.0.30729.9635",
                    probe_sha256=hashlib.sha256((out / "probe.exe").read_bytes()).hexdigest(),
                    rows=json.loads(done.stdout))
    (ROOT / "manifests/windows/crt_atan2_windows_reference.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(len(manifest["rows"]), "atan2 rows")


if __name__ == "__main__":
    main()
