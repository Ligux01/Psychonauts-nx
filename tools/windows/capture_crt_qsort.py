#!/usr/bin/env python3
"""Measure the real VC90 qsort: the exact sequence of comparator calls and the final arrays.

Usage (repository root, WSL with the Windows host tools the CRT captures use):
    python3 tools/windows/capture_crt_qsort.py build/NEW-FOLDER

ARRAYS random arrays (lengths 0 to 600, many short ones; widths 4, 8 and 12; keys from small or
large ranges, so with and without many equal keys; every element carries a unique id after its
key) are sorted by the DLL with a comparator that orders by key only and logs each call. The
digest covers, per array: length, width, every call as (offset of the first argument, offset
of the second, result), and the final bytes. tests/recomp/crt_qsort_probe.c repeats this with
runtime/guest/crt_qsort_fixture.h. Writes manifests/windows/crt_qsort_reference.json.
"""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture_crt_atan2 as C

ROOT = Path(__file__).resolve().parents[2]
SEED, ARRAYS = 0x51534f52, 3000
PREFIX = C.SOURCE.split("extern void probe")[0]
SOURCE = PREFIX + r'''
static unsigned state=SEED_VALUE;
static unsigned next(void){unsigned x=state;x^=x<<13;x^=x>>17;x^=x<<5;state=x;return x;}
static unsigned long long fnv=0xcbf29ce484222325ull;
static void mix(unsigned w){for(unsigned b=0;b<4;b++){fnv^=(w>>(8*b))&255;fnv*=0x100000001b3ull;}}
static unsigned char array[600*12];
static unsigned calls,total_calls;
static int __cdecl compare(const void *a,const void *b){
 int x=*(const int*)a,y=*(const int*)b;int r=(x>y)-(x<y);
 mix((unsigned)((const unsigned char*)a-array));mix((unsigned)((const unsigned char*)b-array));mix((unsigned)r);calls++;
 return r;
}
typedef void (__cdecl *qsort_fn)(void*,size_t,size_t,int(__cdecl*)(const void*,const void*));
void probe_entry(void){
 char path[1024];DWORD n=GetModuleFileNameA(0,path,sizeof path);if(!n||n>=sizeof path)ExitProcess(91);
 while(n&&path[n-1]!='\\'&&path[n-1]!='/')n--;memcpy(path+n,"vc90.manifest",14);
 ACTCTXA a={sizeof a};a.lpSource=path;HANDLE context=CreateActCtxA(&a);ULONG_PTR cookie;
 if(context==INVALID_HANDLE_VALUE||!ActivateActCtx(context,&cookie))ExitProcess(92);
 HMODULE crt=LoadLibraryA("C:\\Windows\\WinSxS\\x86_microsoft.vc90.crt_1fc8b3b9a1e18e3b_9.0.30729.9635_none_508ff82ebcbafee0\\msvcr90.dll");
 if(!crt)ExitProcess(93);qsort_fn sort=(qsort_fn)GetProcAddress(crt,"qsort");if(!sort)ExitProcess(94);
 for(unsigned t=0;t<ARRAYS_VALUE;t++){
  const unsigned shape=next()&3;
  const unsigned count=shape==0?next()%12:shape==1?next()%40:next()%601;
  const unsigned width=(next()%3+1)*4;
  const unsigned range=(next()&1)?(next()%6+1):0x7fffffffu;
  for(unsigned i=0;i<count;i++){
   unsigned key=next()%range;memcpy(array+i*width,&key,4);
   for(unsigned k=4;k<width;k+=4){unsigned id=i*16+k;memcpy(array+i*width+k,&id,4);}
  }
  mix(count);mix(width);calls=0;
  sort(array,count,width,compare);
  for(unsigned i=0;i<count*width;i+=4){unsigned w;memcpy(&w,array+i,4);mix(w);}
  total_calls+=calls;
 }
 str("{\"digest\":[");hex((unsigned)(fnv>>32));str(",");hex((unsigned)fnv);str("],\"calls\":");hex(total_calls);str("}\n");
 DWORD wrote;WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),output,used,&wrote,0);ExitProcess(0);
}
'''


def main():
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True)
    source = SOURCE.replace("SEED_VALUE", "0x%xu" % SEED).replace("ARRAYS_VALUE", "%du" % ARRAYS)
    (out / "probe.c").write_text(source)
    shutil.copy(C.SUPPORT / "vc90.manifest", out / "vc90.manifest")
    for command in (
        [C.GCC, "-m32", "-O1", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
         "-fno-asynchronous-unwind-tables", "-c", C.wsl(out / "probe.c"), "-o", C.wsl(out / "probe.o")],
        ["ld", "-mi386pe", "--entry", "_probe_entry", "--subsystem", "console", "--image-base", "0x10000000",
         "-o", str(out / "probe.exe"), str(out / "probe.o"), str(C.SUPPORT / "kernel32.a")],
        [str(out / "probe.exe")],
    ):
        done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=600)
        if done.returncode:
            raise SystemExit(f"{command[0]} failed {done.returncode}: {done.stderr}")
    result = json.loads(done.stdout)
    reference = dict(function="qsort", dll="msvcr90.dll 9.0.30729.9635", seed=hex(SEED), arrays=ARRAYS,
                     digest=result["digest"], comparator_calls=int(result["calls"], 16),
                     generator="see the probe source in tools/windows/capture_crt_qsort.py",
                     source_sha256=hashlib.sha256(source.encode()).hexdigest(),
                     probe_sha256=hashlib.sha256((out / "probe.exe").read_bytes()).hexdigest())
    (ROOT / "manifests/windows/crt_qsort_reference.json").write_text(json.dumps(reference, indent=2) + "\n")
    print(json.dumps(reference, indent=2))


if __name__ == "__main__":
    main()
