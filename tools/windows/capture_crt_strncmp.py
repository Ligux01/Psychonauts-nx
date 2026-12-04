#!/usr/bin/env python3
"""Measure real VC90 strncmp on authored strings; run from the repository root with OUT."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
GCC = "/mnt/c/msys64/ucrt64/bin/gcc.exe"
SUPPORT = Path(__file__).resolve().parents[2] / ("build/fixtures/phase49/windows-trig-tan")
ROWS = [(b"abc", b"abc", 3), (b"abc", b"abd", 3), (b"abd", b"abc", 3), (b"abc", b"abz", 3), (b"abz", b"abc", 3),
        (b"abc", b"ab", 3), (b"ab", b"abc", 3), (b"", b"a", 1), (b"a", b"", 1), (b"abc", b"abd", 2), (b"abc", b"xyz", 0),
        (b"\x80", b"\x01", 1), (b"\x01", b"\x80", 1), (b"\xff", b"\x01", 1), (b"\x01", b"\xff", 1),
        (b"aaaaaaaa", b"aaaaaaab", 8), (b"aaaaaaaaaaaaaaaa", b"aaaaaaaaaaaaaaab", 16), (b"aaaaaaab", b"aaaaaaaa", 8),
        (b"abc\0x", b"abc\0y", 5), (b"same-long-prefix-1", b"same-long-prefix-2", 18), (b"abcdefg", b"abcdefz", 7),
        (b"abcde", b"abcdz", 5), (b"abc", b"abd", 1000)]
SOURCE = r'''#include <windows.h>
void *memcpy(void*d,const void*s,size_t n){unsigned char*a=d;const unsigned char*b=s;while(n--)*a++=*b++;return d;}
void *memset(void*d,int c,size_t n){unsigned char*a=d;while(n--)*a++=(unsigned char)c;return d;}
static char t[16384];static unsigned u;
static void str(const char*s){while(*s)t[u++]=*s++;}
static void hex(unsigned v){const char*d="0123456789abcdef";t[u++]='"';for(int s=28;s>=0;s-=4)t[u++]=d[(v>>s)&15];t[u++]='"';}
typedef int (__cdecl *cmp)(const char*,const char*,size_t);
static const struct{const char*a,*b;unsigned n;}rows[]={ROW_LIST};
void probe_entry(void){
 char path[1024];DWORD n=GetModuleFileNameA(0,path,sizeof path);if(!n||n>=sizeof path)ExitProcess(91);
 while(n&&path[n-1]!='\\'&&path[n-1]!='/')n--;memcpy(path+n,"vc90.manifest",14);
 ACTCTXA a={sizeof a};a.lpSource=path;HANDLE context=CreateActCtxA(&a);ULONG_PTR cookie;
 if(context==INVALID_HANDLE_VALUE||!ActivateActCtx(context,&cookie))ExitProcess(92);
 HMODULE crt=LoadLibraryA("C:\\Windows\\WinSxS\\x86_microsoft.vc90.crt_1fc8b3b9a1e18e3b_9.0.30729.9635_none_508ff82ebcbafee0\\msvcr90.dll");
 cmp f=crt?(cmp)GetProcAddress(crt,"strncmp"):0;if(!f)ExitProcess(93);
 str("[");for(unsigned i=0;i<sizeof rows/sizeof *rows;i++){if(i)str(",");hex((unsigned)f(rows[i].a,rows[i].b,rows[i].n));}str("]\n");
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
    source = SOURCE.replace("ROW_LIST", ",".join("{%s,%s,%du}" % (literal(a), literal(b), n) for a, b, n in ROWS))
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
    manifest = dict(function="strncmp", dll="msvcr90.dll", version="9.0.30729.9635",
                    probe_sha256=hashlib.sha256((out / "probe.exe").read_bytes()).hexdigest(),
                    rows=[dict(first=a.hex(), second=b.hex(), count=n, result=r) for (a, b, n), r in zip(ROWS, results)])
    (ROOT / "manifests/windows/crt_strncmp_windows_reference.json").write_text(json.dumps(manifest, indent=1) + "\n")
    print(len(results), "strncmp rows")


if __name__ == "__main__":
    main()
