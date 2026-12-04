#!/usr/bin/env python3
"""Measure D3DXMatrixInverse on singular and nearly singular matrices (real 32-bit DLL, WSL interop).

Run from the repository root with the output directory as the only argument. Each case calls
the DLL with the result matrix and the determinant pre-filled with marker words, and records the
return value (the result pointer or NULL), every word of both afterwards, and MXCSR before and
after. Same calling harness as tools/windows/capture_d3dx_inverse.py.

Found on the Switch (hardware v19, 2026-11-20): a call during play stopped in the port's
D3DXMatrixInverse, which refuses inputs it has no measurement for (a zero determinant, or one whose
reciprocal the measured RCPSS table does not cover).
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

GCC = "/mnt/c/msys64/ucrt64/bin/gcc.exe"
ONE, ZERO = "3f800000", "00000000"


def diagonal(a, b, c, d):
    return [a, ZERO, ZERO, ZERO, ZERO, b, ZERO, ZERO, ZERO, ZERO, c, ZERO, ZERO, ZERO, ZERO, d]


CASES = {
    "zero matrix": [ZERO] * 16,
    "identity with m11 = 0": diagonal(ZERO, ONE, ONE, ONE),
    "two equal rows": ["3f800000", "40000000", "40400000", ZERO, "3f800000", "40000000", "40400000", ZERO,
                       ZERO, ZERO, ONE, ZERO, ZERO, ZERO, ZERO, ONE],
    "scale 1e-20 twice (det 1e-40, denormal)": diagonal("1e3ce508", "1e3ce508", ONE, ONE),
    "scale 1e-30 three times (det underflows)": diagonal("0da24260", "0da24260", "0da24260", ONE),
    "scale 1e19 twice (det 1e38)": diagonal("5f0ac723", "5f0ac723", ONE, ONE),
    "scale 1e30 twice (det overflows)": diagonal("7149f2ca", "7149f2ca", ONE, ONE),
    "projection row 3 zero": ["3f800000", ZERO, ZERO, ZERO, ZERO, "3f800000", ZERO, ZERO,
                              ZERO, ZERO, ZERO, ZERO, ZERO, ZERO, ZERO, ZERO],
}

SOURCE = r'''#include <windows.h>
extern void *call3(FARPROC f,void *a,void *b,const void *c,unsigned *abi);
__asm__(".text\n.globl _call3\n_call3:\npushl %ebp\nmovl %esp,%ebp\npushl %edi\n"
 "movl 24(%ebp),%edi\nmovl %esp,0(%edi)\nfnstcw 20(%edi)\nstmxcsr 28(%edi)\n"
 "pushl 20(%ebp)\npushl 16(%ebp)\npushl 12(%ebp)\ncall *8(%ebp)\n"
 "movl %esp,4(%edi)\nmovl %eax,8(%edi)\nfnstcw 24(%edi)\nstmxcsr 32(%edi)\n"
 "movl -4(%ebp),%edi\nleave\nret\n");
static char output[16384];static unsigned used;
static void append(const char *s){while(*s)output[used++]=*s++;}
static void hex(unsigned v){const char *d="0123456789abcdef";append("\"");for(int s=28;s>=0;s-=4)output[used++]=d[(v>>s)&15];append("\"");}
static void words(const unsigned *v,unsigned n){append("[");for(unsigned i=0;i<n;i++){if(i)append(",");hex(v[i]);}append("]");}
static const unsigned cases[][16]={CASE_WORDS};
void probe_entry(void){
 HMODULE dll=LoadLibraryA("C:\\Windows\\SysWOW64\\d3dx9_40.dll");
 FARPROC f=dll?GetProcAddress(dll,"D3DXMatrixInverse"):0;if(!f)ExitProcess(90);
 append("[");
 for(unsigned c=0;c<sizeof cases/sizeof *cases;c++){
  unsigned box[18],det[3]={0x12345678u,0x7fc0d37eu,0x98765432u},abi[9]={0},input[16];
  for(unsigned i=0;i<18;i++)box[i]=0x7f13579bu+i;
  for(unsigned i=0;i<16;i++)input[i]=cases[c][i];
  void *r=call3(f,box+1,det+1,input,abi);
  if(abi[0]!=abi[1]||box[0]!=0x7f13579bu||box[17]!=0x7f1357acu||det[0]!=0x12345678u||det[2]!=0x98765432u)ExitProcess(91);
  if(c)append(",");
  append("{\"returned\":");append(r==box+1?"\"result pointer\"":r?"\"other\"":"\"NULL\"");
  append(",\"matrix_u32\":");words(box+1,16);append(",\"determinant_u32\":");hex(det[1]);
  append(",\"mxcsr_before_after\":");words(abi+7,2);append(",\"x87_control_before_after\":");words(abi+5,2);append("}");
 }
 append("]\n");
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
    source = SOURCE.replace("CASE_WORDS", ",".join("{" + ",".join("0x%su" % w for w in words) + "}"
                                                     for words in CASES.values()))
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
    results = json.loads(done.stdout)
    report = dict(cases=[dict(name=name, input_u32=words, **result) for (name, words), result in zip(CASES.items(), results)],
                  source_sha256=hashlib.sha256(source.encode()).hexdigest(),
                  probe_sha256=hashlib.sha256((out / "probe.exe").read_bytes()).hexdigest())
    (out / "capture.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
