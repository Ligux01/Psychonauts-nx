#!/usr/bin/env python3
"""Measure real VC90 sscanf on authored inputs; run from the repository root with OUT.

Each row is an input string and a format. The probe passes eight pointers, one into each
32-byte slot of a buffer filled with 0xCC, and records the return value and the whole buffer.
Whatever a conversion writes, and how many bytes, is therefore captured without the probe
knowing the types. Writes manifests/windows/crt_sscanf_windows_reference.json.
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
SLOTS, SLOT_BYTES = 8, 32

# (input, format). The first group is every constant format the game passes.
ROWS = [
    (b"1.5", b"%f"), (b"-0.25", b"%f"), (b"3", b"%f"), (b"", b"%f"), (b"x", b"%f"),
    (b"[3,4]", b"[%u,%u]"), (b"[ 3 , 4 ]", b"[%u,%u]"), (b"[3;4]", b"[%u,%u]"), (b"[", b"[%u,%u]"), (b"", b"[%u,%u]"),
    (b"Linked 12,34", b"Linked %u,%u"), (b"Linked 12", b"Linked %u,%u"), (b"Link 12,34", b"Linked %u,%u"),
    (b"self.value = 7", b"self.value = %d"), (b"self.value = -7", b"self.value = %d"), (b"self.value=7", b"self.value = %d"),
    (b"self.GIOColNum=12", b"self.GIOColNum=%d"), (b"self.GIOColNum= 12", b"self.GIOColNum=%d"),
    (b"alpha beta", b"%s %s"), (b"  alpha\tbeta  gamma", b"%s %s"), (b"alpha", b"%s %s"), (b"", b"%s %s"),
    (b"tex 1.0 mode 2.5", b"%s %s %f %s %f"), (b"tex a 1.0 b 2.5", b"%s %s %f %s %f"), (b"a b c", b"%s %s %f %s %f"),
    # integers
    (b"42", b"%d"), (b"-42", b"%d"), (b"+42", b"%d"), (b"  42", b"%d"), (b"42abc", b"%d%s"), (b"abc", b"%d"),
    (b"2147483647", b"%d"), (b"2147483648", b"%d"), (b"4294967296", b"%d"), (b"99999999999", b"%d"),
    (b"-2147483649", b"%d"), (b"-1", b"%u"), (b"4294967295", b"%u"), (b"4294967296", b"%u"),
    (b"0x1F", b"%x"), (b"1f", b"%x"), (b"0X1f", b"%X"), (b"ff", b"%2x"), (b"0x", b"%x"), (b"-ff", b"%x"),
    (b"017", b"%o"), (b"089", b"%o"), (b"0x1A", b"%i"), (b"017", b"%i"), (b"-17", b"%i"), (b"0", b"%i"),
    (b"12345", b"%3d%d"), (b"12 34", b"%*d %d"), (b"123", b"%hd"), (b"70000", b"%hd"), (b"123", b"%ld"),
    (b"123456789012", b"%I64d"), (b"-5", b"%I64u"), (b"7", b"%I32d"),
    # floats
    (b"1e3", b"%f"), (b"1E-3", b"%e"), (b".5", b"%f"), (b"5.", b"%f"), (b"-.5e2", b"%g"), (b"1e", b"%f%s"),
    (b"e5", b"%f"), (b"+", b"%f"), (b"-", b"%f"), (b"1.5", b"%lf"), (b"0.1", b"%lf"), (b"0.1", b"%f"),
    (b"3.14159265358979", b"%lf"), (b"1e40", b"%f"), (b"1e-50", b"%f"), (b"1e400", b"%lf"), (b"123.456", b"%4f%f"),
    (b"1.5", b"%Lf"), (b"inf", b"%f"), (b"nan", b"%f"), (b"0x10", b"%f"),
    # strings and characters
    (b"hello", b"%3s%s"), (b"hello world", b"%s"), (b"ab", b"%c"), (b" ab", b"%c"), (b"abcd", b"%3c"),
    (b"abc123", b"%[a-z]%d"), (b"abc123", b"%[^0-9]%s"), (b"]x", b"%[]x]"), (b"a-b", b"%[a-]"), (b"xyz", b"%[a-c]"),
    (b"abcdef", b"%2[a-z]"),
    # literals, whitespace, %%, %n
    (b"a1", b"a%d"), (b"b1", b"a%d"), (b"  1", b" %d"), (b"1", b"  %d  "), (b"5%", b"%d%%"), (b"5 %", b"%d%%"),
    (b"5x", b"%d%%"), (b"abc", b"%s%n"), (b"abc", b"%2s%n%s"), (b"12", b"%n%d"), (b"", b"%n"), (b"", b""),
    (b"  ", b"%d"), (b"1 2 3 4 5 6 7 8", b"%d %d %d %d %d %d %d %d"), (b"7", b"%*d"), (b"7", b"%*d%n"),
    # edge cases that decide the end-of-input rule and prefix handling
    (b"7", b"%*d%d"), (b"5 %7", b"%d%%%d"), (b"5%7", b"%d%%%d"), (b"0xg", b"%x"), (b"0xg", b"%i"), (b"+x", b"%d"),
    (b"-", b"%d"), (b".", b"%f"), (b".e1", b"%f"), (b"1ex", b"%f%s"), (b"1e+", b"%f%s"), (b"1e+5x", b"%f%s"),
    (b"ab", b"%3c"), (b"", b"%c"), (b"", b"%[a]"), (b"z-a", b"%[z-a]"), (b"12", b"%1d%1d"), (b"-5", b"%1d"),
    (b"1.5e3", b"%3f%s"), (b"  x", b"%n%s%n"), (b"x", b"x%n"), (b"x", b"y%n"), (b"5", b"%p"), (b"1f", b"%lx"),
    (b"9", b"%lld"), (b"9", b"%hhd"), (b"9", b"%jd"), (b"ab", b"%lc"), (b"ab", b"%ls"), (b"ab", b"%S"),
]

SOURCE = r'''#include <windows.h>
void *memcpy(void*d,const void*s,size_t n){unsigned char*a=d;const unsigned char*b=s;while(n--)*a++=*b++;return d;}
void *memset(void*d,int c,size_t n){unsigned char*a=d;while(n--)*a++=(unsigned char)c;return d;}
static char t[262144];static unsigned u;
static void str(const char*s){while(*s)t[u++]=*s++;}
static void hex(unsigned v){const char*d="0123456789abcdef";t[u++]='"';for(int s=28;s>=0;s-=4)t[u++]=d[(v>>s)&15];t[u++]='"';}
static void bytes(const unsigned char*p,unsigned n){const char*d="0123456789abcdef";t[u++]='"';for(unsigned i=0;i<n;i++){t[u++]=d[p[i]>>4];t[u++]=d[p[i]&15];}t[u++]='"';}
typedef int (__cdecl *scan)(const char*,const char*,...);
static const struct{const char*input,*format;}rows[]={ROW_LIST};
static unsigned char slots[SLOTS*SLOT_BYTES];
void probe_entry(void){
 char path[1024];DWORD n=GetModuleFileNameA(0,path,sizeof path);if(!n||n>=sizeof path)ExitProcess(91);
 while(n&&path[n-1]!='\\'&&path[n-1]!='/')n--;memcpy(path+n,"vc90.manifest",14);
 ACTCTXA a={sizeof a};a.lpSource=path;HANDLE context=CreateActCtxA(&a);ULONG_PTR cookie;
 if(context==INVALID_HANDLE_VALUE||!ActivateActCtx(context,&cookie))ExitProcess(92);
 HMODULE crt=LoadLibraryA("C:\\Windows\\WinSxS\\x86_microsoft.vc90.crt_1fc8b3b9a1e18e3b_9.0.30729.9635_none_508ff82ebcbafee0\\msvcr90.dll");
 scan f=crt?(scan)GetProcAddress(crt,"sscanf"):0;if(!f)ExitProcess(93);
 str("[");
 for(unsigned i=0;i<sizeof rows/sizeof *rows;i++){
  memset(slots,0xCC,sizeof slots);
  unsigned char*s=slots;
  int r=f(rows[i].input,rows[i].format,s,s+SLOT_BYTES,s+2*SLOT_BYTES,s+3*SLOT_BYTES,s+4*SLOT_BYTES,s+5*SLOT_BYTES,s+6*SLOT_BYTES,s+7*SLOT_BYTES);
  if(i)str(",");str("[");hex((unsigned)r);str(",");bytes(slots,sizeof slots);str("]");
 }
 str("]\n");
 DWORD w;WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),t,u,&w,0);ExitProcess(0);
}
'''


def literal(data):
    return '""'.join('"\\x%02x"' % byte for byte in data) or '""'


def wsl(path):
    return "//wsl.localhost/Ubuntu" + str(path)


def main():
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    source = SOURCE.replace("ROW_LIST", ",".join("{%s,%s}" % (literal(a), literal(b)) for a, b in ROWS))
    source = source.replace("SLOTS*SLOT_BYTES", str(SLOTS * SLOT_BYTES)).replace("SLOT_BYTES", str(SLOT_BYTES))
    (out / "probe.c").write_text(source)
    shutil.copy(SUPPORT / "vc90.manifest", out / "vc90.manifest")
    for command in (
        [GCC, "-m32", "-O1", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
         "-fno-asynchronous-unwind-tables", "-c", wsl(out / "probe.c"), "-o", wsl(out / "probe.o")],
        ["ld", "-mi386pe", "--entry", "_probe_entry", "--subsystem", "console", "--image-base", "0x10000000",
         "-o", str(out / "probe.exe"), str(out / "probe.o"), str(SUPPORT / "kernel32.a")],
        [str(out / "probe.exe")],
    ):
        done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        if done.returncode:
            raise SystemExit(f"{command[0]} failed {done.returncode}: {done.stderr}")
    results = json.loads(done.stdout)
    manifest = dict(function="sscanf", dll="msvcr90.dll", version="9.0.30729.9635", slots=SLOTS, slot_bytes=SLOT_BYTES,
                    fill=0xCC, probe_sha256=hashlib.sha256((out / "probe.exe").read_bytes()).hexdigest(),
                    rows=[dict(input=i.hex(), format=f.hex(), result=r, slots=s) for (i, f), (r, s) in zip(ROWS, results)])
    (ROOT / "manifests/windows/crt_sscanf_windows_reference.json").write_text(json.dumps(manifest, indent=1) + "\n")
    print(len(results), "sscanf rows")


if __name__ == "__main__":
    main()
