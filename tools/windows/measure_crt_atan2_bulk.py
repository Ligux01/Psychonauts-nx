#!/usr/bin/env python3
"""Measure the real VC90 _CIatan2 on many random single-precision (y, x) pairs and compare
it with the host's double-precision atan2.

Usage (repository root, WSL with the Windows host tools the CRT captures use):
    python3 tools/windows/measure_crt_atan2_bulk.py build/NEW-FOLDER

The game loads both arguments from floats and runs with the x87 control word 0x27F.
_CIatan2 leaves an 80-bit FPATAN result in ST(0); the runtime holds x87 registers as doubles,
so the question is whether that result rounded to double equals atan2(y, x) of the host's
libm. Writes NEW-FOLDER/results.bin (raw rows) and NEW-FOLDER/summary.json; the summary is
also written to manifests/windows/crt_atan2_bulk_reference.json.
"""
import hashlib
import json
import math
from pathlib import Path
import shutil
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture_crt_atan2 as C

ROOT = Path(__file__).resolve().parents[2]
SEED, COUNT = 0x41544e32, 500000
PREFIX = C.SOURCE.split("static const unsigned inputs")[0]
SOURCE = PREFIX + r'''
static unsigned state=SEED_VALUE;
static unsigned next(void){unsigned x=state;x^=x<<13;x^=x>>17;x^=x<<5;state=x;return x;}
/* Mostly normal floats of moderate size (2^-27 to 2^29), some zeros and subnormals; either sign. */
static unsigned word(void){unsigned k=next()&15,v=next();if(k==0)return v&0x80000000u;if(k==1)return v&0x807fffffu;return (v&0x807fffffu)|((100+next()%57)<<23);}
static unsigned char rows[4096*18];
void probe_entry(void){
 char path[1024];DWORD n=GetModuleFileNameA(0,path,sizeof path);if(!n||n>=sizeof path)ExitProcess(91);
 while(n&&path[n-1]!='\\'&&path[n-1]!='/')n--;memcpy(path+n,"vc90.manifest",14);
 ACTCTXA a={sizeof a};a.lpSource=path;HANDLE context=CreateActCtxA(&a);ULONG_PTR cookie;
 if(context==INVALID_HANDLE_VALUE||!ActivateActCtx(context,&cookie))ExitProcess(92);
 HMODULE crt=LoadLibraryA("C:\\Windows\\WinSxS\\x86_microsoft.vc90.crt_1fc8b3b9a1e18e3b_9.0.30729.9635_none_508ff82ebcbafee0\\msvcr90.dll");
 if(!crt)ExitProcess(93);void*fn=GetProcAddress(crt,"_CIatan2");if(!fn)ExitProcess(94);
 HANDLE out=GetStdHandle(STD_OUTPUT_HANDLE);unsigned fill=0;
 for(unsigned i=0;i<COUNT_VALUE;i++){
  unsigned y=word(),x=word(),r[20]={0};probe(fn,y,x,r);
  if((r[0]>>11&7)!=5||(r[7]>>11&7)!=6||r[1]!=0x27f||r[8]!=0x27f||r[2]!=r[3]||r[10]!=0x3f800000)ExitProcess(95);
  memcpy(rows+fill,&y,4);memcpy(rows+fill+4,&x,4);memcpy(rows+fill+8,&r[14],8);memcpy(rows+fill+16,&r[16],2);fill+=18;
  if(fill==sizeof rows){DWORD wrote;if(!WriteFile(out,rows,fill,&wrote,0)||wrote!=fill)ExitProcess(96);fill=0;}
 }
 if(fill){DWORD wrote;if(!WriteFile(out,rows,fill,&wrote,0)||wrote!=fill)ExitProcess(96);}
 ExitProcess(0);
}
'''


def extended_to_double(mantissa, sign_exponent):
    """The 80-bit value rounded to the nearest double (ties to even)."""
    sign = -1.0 if sign_exponent >> 15 else 1.0
    exponent = sign_exponent & 0x7fff
    if exponent == 0 and mantissa == 0:
        return math.copysign(0.0, sign)
    if exponent == 0x7fff:
        raise ValueError("non-finite result")
    from fractions import Fraction
    value = Fraction(mantissa) * Fraction(2) ** (exponent - 16383 - 63)
    return sign * float(value)  # Fraction -> float rounds to nearest, ties to even


def main():
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True)
    source = SOURCE.replace("SEED_VALUE", "0x%xu" % SEED).replace("COUNT_VALUE", "%du" % COUNT)
    (out / "probe.c").write_text(source)
    shutil.copy(C.SUPPORT / "vc90.manifest", out / "vc90.manifest")
    for command in (
        [C.GCC, "-m32", "-O1", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
         "-fno-asynchronous-unwind-tables", "-c", C.wsl(out / "probe.c"), "-o", C.wsl(out / "probe.o")],
        ["ld", "-mi386pe", "--entry", "_probe_entry", "--subsystem", "console", "--image-base", "0x10000000",
         "-o", str(out / "probe.exe"), str(out / "probe.o"), str(C.SUPPORT / "kernel32.a")],
    ):
        done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        if done.returncode:
            raise SystemExit(f"{command[0]} failed {done.returncode}: {done.stderr}")
    with open(out / "results.bin", "wb") as sink:
        done = subprocess.run([str(out / "probe.exe")], stdin=subprocess.DEVNULL, stdout=sink, timeout=1800)
    if done.returncode:
        raise SystemExit("probe exited %d" % done.returncode)
    data = (out / "results.bin").read_bytes()
    if len(data) != 18 * COUNT:
        raise SystemExit("truncated: %d bytes" % len(data))
    equal_double = equal_float = 0
    differ = []
    for offset in range(0, len(data), 18):
        y, x, mantissa, sign_exponent = struct.unpack_from("<IIQH", data, offset)
        fy, fx = (struct.unpack("<f", struct.pack("<I", w))[0] for w in (y, x))
        dll = extended_to_double(mantissa, sign_exponent)
        host = math.atan2(fy, fx)
        if struct.pack("<d", dll) == struct.pack("<d", host):
            equal_double += 1
        elif len(differ) < 50:
            differ.append(dict(y="%08x" % y, x="%08x" % x, dll_extended="%04x%016x" % (sign_exponent, mantissa),
                               dll_double=struct.pack(">d", dll).hex(), host_double=struct.pack(">d", host).hex()))
        if struct.pack("<f", dll) == struct.pack("<f", host):
            equal_float += 1
    summary = dict(function="_CIatan2", dll="msvcr90.dll 9.0.30729.9635", control_word="0x27f", seed=hex(SEED), count=COUNT,
                   generator="xorshift32; see the probe source", probe_sha256=hashlib.sha256((out / "probe.exe").read_bytes()).hexdigest(),
                   results_sha256=hashlib.sha256(data).hexdigest(),
                   equal_after_rounding_to_double=equal_double, equal_after_rounding_to_float=equal_float,
                   host_libm="glibc atan2 (this machine)", first_differences=differ)
    (out / "summary.json").write_text(json.dumps(summary, indent=1) + "\n")
    (ROOT / "manifests/windows/crt_atan2_bulk_reference.json").write_text(json.dumps(summary, indent=1) + "\n")
    print(json.dumps({k: v for k, v in summary.items() if k != "first_differences"}, indent=1))
    print(len(differ), "differences listed")


if __name__ == "__main__":
    main()
