#!/usr/bin/env python3
"""Measure a real VC90 unary x87 math function (_CIacos, _CIasin, _CIatan, _CIlog, _CIlog10) on
many random single-precision arguments and compare it with the host's double-precision libm.

Usage (repository root, WSL with the Windows host tools the CRT captures use):
    python3 tools/windows/measure_crt_unary_bulk.py FUNCTION build/NEW-FOLDER

The game loads the argument from a float and runs with the x87 control word 0x27F. The DLL
leaves an 80-bit result in ST(0); the runtime holds x87 registers as doubles. The summary says
how many results equal the host's after rounding to double and to float, and carries a digest
of the float-rounded results for tests; it is written to
manifests/windows/crt_<function>_bulk_reference.json.
"""
import hashlib
import json
import math
from fractions import Fraction
from pathlib import Path
import shutil
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture_crt_atan2 as C

ROOT = Path(__file__).resolve().parents[2]
COUNT = 500000
# Generators of float words, written in C. "unit": [-1, 1] as the game clamps for acos/asin;
# "any": moderate floats of either sign; "positive": positive moderate floats and subnormals.
DOMAINS = {
    "_CIacos": ("unit", math.acos), "_CIasin": ("unit", math.asin), "_CIatan": ("any", math.atan),
    "_CIlog": ("positive", math.log), "_CIlog10": ("positive", math.log10),
    "_CIexp": ("double", math.exp), "_CItan": ("double", math.tan),
}
GENERATORS = {
    "unit": "unsigned k=next()&15,v=next();if(k==0)return v&0x80000000u;if(k==1)return (v&0x80000000u)|0x3f800000u;"
            "return (v&0x807fffffu)|((90+next()%37)<<23);",
    "any": "unsigned k=next()&15,v=next();if(k==0)return v&0x80000000u;if(k==1)return v&0x807fffffu;"
           "return (v&0x807fffffu)|((100+next()%57)<<23);",
    "positive": "unsigned k=next()&15,v=next();if(k==1)return v&0x007fffffu|1u;return (v&0x007fffffu)|((100+next()%57)<<23);",
    # Doubles: the high word (sign, exponent from 2^-30 to 2^9, top of the fraction); the low
    # word of the fraction comes from a second call. Magnitudes stay below 700, inside exp's range.
    "double": "unsigned k=next()&15,v=next();if(k==0)return v&0x80000000u;"
              "return (v&0x800fffffu)|((993+next()%39)<<20);",
}
PREFIX = C.SOURCE.split("extern void probe")[0]
SOURCE = PREFIX + r'''
extern void probe(void*,unsigned,unsigned,unsigned*);
__asm__(".text\n.globl _probe\n_probe:\npushl %ebp\nmovl %esp,%ebp\npushl %ebx\npushl %esi\npushl %edi\n"
 "movl 20(%ebp),%edi\nmovl 8(%ebp),%esi\n"
 "fninit\nsubl $4,%esp\nmovw $0x027f,(%esp)\nfldcw (%esp)\naddl $4,%esp\n"
 "fld1\nLOAD_ARGUMENT\nfnstsw %ax\nmovzwl %ax,%eax\nmovl %eax,0(%edi)\nfnstcw 4(%edi)\nmovl %esp,8(%edi)\n"
 "call *%esi\nmovl %esp,12(%edi)\nfnstsw %ax\nmovzwl %ax,%eax\nmovl %eax,28(%edi)\nfnstcw 32(%edi)\n"
 "fstpt 56(%edi)\nfstps 40(%edi)\n"
 "popl %edi\npopl %esi\npopl %ebx\npopl %ebp\nret\n");
static unsigned state=SEED_VALUE;
static unsigned next(void){unsigned x=state;x^=x<<13;x^=x>>17;x^=x<<5;state=x;return x;}
static unsigned word(void){GENERATOR}
static unsigned char rows[4096*18];
void probe_entry(void){
 char path[1024];DWORD n=GetModuleFileNameA(0,path,sizeof path);if(!n||n>=sizeof path)ExitProcess(91);
 while(n&&path[n-1]!='\\'&&path[n-1]!='/')n--;memcpy(path+n,"vc90.manifest",14);
 ACTCTXA a={sizeof a};a.lpSource=path;HANDLE context=CreateActCtxA(&a);ULONG_PTR cookie;
 if(context==INVALID_HANDLE_VALUE||!ActivateActCtx(context,&cookie))ExitProcess(92);
 HMODULE crt=LoadLibraryA("C:\\Windows\\WinSxS\\x86_microsoft.vc90.crt_1fc8b3b9a1e18e3b_9.0.30729.9635_none_508ff82ebcbafee0\\msvcr90.dll");
 if(!crt)ExitProcess(93);void*fn=GetProcAddress(crt,FUNCTION_NAME);if(!fn)ExitProcess(94);
 HANDLE out=GetStdHandle(STD_OUTPUT_HANDLE);unsigned fill=0;
 for(unsigned i=0;i<COUNT_VALUE;i++){
  unsigned x=word(),low=DOUBLE_ARGUMENT?next():0,r[20]={0};
  if(DOUBLE_ARGUMENT)probe(fn,low,x,r);else probe(fn,x,0,r);   /* the argument starts at 12(%ebp) */
  if((r[0]>>11&7)!=6||(r[7]>>11&7)!=6||r[1]!=0x27f||r[8]!=0x27f||r[2]!=r[3]||r[10]!=0x3f800000)ExitProcess(95);
  memcpy(rows+fill,&x,4);memcpy(rows+fill+4,&low,4);memcpy(rows+fill+8,&r[14],8);memcpy(rows+fill+16,&r[16],2);fill+=18;
  if(fill==sizeof rows){DWORD wrote;if(!WriteFile(out,rows,fill,&wrote,0)||wrote!=fill)ExitProcess(96);fill=0;}
 }
 if(fill){DWORD wrote;if(!WriteFile(out,rows,fill,&wrote,0)||wrote!=fill)ExitProcess(96);}
 ExitProcess(0);
}
'''


def extended(mantissa, sign_exponent):
    """(sign, exact value) of an 80-bit number; raises for infinities and NaNs."""
    exponent = sign_exponent & 0x7fff
    if exponent == 0x7fff:
        raise ValueError("non-finite result")
    return sign_exponent >> 15, Fraction(mantissa) * Fraction(2) ** (exponent - 16383 - 63)


def round_float_bits(sign, value):
    if value == 0:
        return sign << 31
    exponent = max(math.frexp(float(value))[1] - 1, -126)
    unit = Fraction(2) ** (exponent - 23)
    quotient = value / unit
    whole = int(quotient)
    rest = quotient - whole
    if rest > Fraction(1, 2) or (rest == Fraction(1, 2) and whole % 2):
        whole += 1
    return struct.unpack("<I", struct.pack("<f", (-1.0 if sign else 1.0) * float(whole * unit)))[0]


def main():
    function, out = sys.argv[1], Path(sys.argv[2]).resolve()
    domain, host = DOMAINS[function]
    seed = int.from_bytes(hashlib.sha256(function.encode()).digest()[:4], "little") | 1
    out.mkdir(parents=True)
    source = (SOURCE.replace("SEED_VALUE", "0x%xu" % seed).replace("COUNT_VALUE", "%du" % COUNT)
              .replace("GENERATOR", GENERATORS[domain]).replace("FUNCTION_NAME", json.dumps(function))
              .replace("DOUBLE_ARGUMENT", "1" if domain == "double" else "0")
              .replace("LOAD_ARGUMENT", "fldl 12(%ebp)" if domain == "double" else "flds 12(%ebp)"))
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
    ulps = {}
    differ = []
    digest = 0xcbf29ce484222325
    for offset in range(0, len(data), 18):
        x, low, mantissa, sign_exponent = struct.unpack_from("<IIQH", data, offset)
        if domain == "double":
            argument = struct.unpack("<d", struct.pack("<II", low, x))[0]
        else:
            argument = struct.unpack("<f", struct.pack("<I", x))[0]
        sign, value = extended(mantissa, sign_exponent)
        dll_float = None if domain == "double" else round_float_bits(sign, value)
        dll_double = (-1.0 if sign else 1.0) * float(value)
        mine = host(argument)
        dll_double_bits = struct.unpack("<Q", struct.pack("<d", dll_double))[0]
        for word in ((x, low, dll_double_bits & 0xffffffff, dll_double_bits >> 32) if domain == "double" else (x, dll_float)):
            for b in range(4):
                digest = ((digest ^ ((word >> (8 * b)) & 255)) * 0x100000001b3) & 0xffffffffffffffff
        if struct.pack("<d", dll_double) == struct.pack("<d", mine):
            equal_double += 1
        else:
            a, b = (struct.unpack("<q", struct.pack("<d", v))[0] for v in (dll_double, mine))
            ulps[abs(a - b)] = ulps.get(abs(a - b), 0) + 1
            if len(differ) < 20:
                differ.append(dict(x="%08x" % x, dll_extended="%04x%016x" % (sign_exponent, mantissa),
                                   host_double=struct.pack(">d", mine).hex()))
        if dll_float is not None and dll_float == struct.unpack("<I", struct.pack("<f", mine))[0]:
            equal_float += 1
    summary = dict(function=function, dll="msvcr90.dll 9.0.30729.9635", control_word="0x27f", domain=domain,
                   seed=hex(seed), count=COUNT, generator=GENERATORS[domain],
                   probe_sha256=hashlib.sha256((out / "probe.exe").read_bytes()).hexdigest(),
                   results_sha256=hashlib.sha256(data).hexdigest(), host_libm="glibc (this machine)",
                   equal_after_rounding_to_double=equal_double, double_ulp_differences={str(k): v for k, v in sorted(ulps.items())},
                   equal_after_rounding_to_float=equal_float, float_digest="%016x" % digest,
                   float_digest_note=("FNV-1a 64 over (high word, low word, the 80-bit result rounded to double: low, high) words, little-endian, in generator order"
                                      if domain == "double" else
                                      "FNV-1a 64 over (x, the 80-bit result rounded directly to float) words, little-endian, in generator order"),
                   first_differences=differ)
    name = function.lstrip("_").lower()
    (ROOT / ("manifests/windows/crt_%s_bulk_reference.json" % name)).write_text(json.dumps(summary, indent=1) + "\n")
    print(json.dumps({k: v for k, v in summary.items() if k not in ("first_differences", "generator")}, indent=1))


if __name__ == "__main__":
    main()
