#!/usr/bin/env python3
"""Measure the real VC90 sprintf with "%.16g" (the form the game's Lua uses for numbers) on many
doubles, with the x87 control word the game runs with (0x27F), and compare it with the
runtime's formatting: correctly rounded digits (glibc) and VC90's exponent of at least three
digits.

With --format %f (a profile's .ini, roadmap M5): VC90's "%f" against the runtime's model, the
value's 17 significant digits correctly rounded, rounded again to six places with ties going up,
zeros past the 17th digit.

Usage (repository root, WSL with the Windows host tools the CRT captures use):
    python3 tools/windows/measure_crt_sprintf_g.py build/NEW-FOLDER [--format %f]

Writes NEW-FOLDER/results.txt (one "bits text" line per value) and the summary to
manifests/windows/crt_sprintf_g_reference.json (crt_sprintf_f_reference.json for %f).
"""
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture_crt_atan2 as C

ROOT = Path(__file__).resolve().parents[2]
SEED, COUNT = 0x25313667, 300000
PREFIX = C.SOURCE.split("extern void probe")[0]
SOURCE = PREFIX + r'''
static unsigned state=SEED_VALUE;
static unsigned next(void){unsigned x=state;x^=x<<13;x^=x>>17;x^=x<<5;state=x;return x;}
/* A quarter each: any finite bit pattern; integers up to 2^31; decimals with up to four digits
   after the point; dyadic fractions of moderate size. Either sign. */
static double value(void){
 unsigned kind=next()&3,sign=next()&1;double d;
 if(kind==0){unsigned long long u;do{u=((unsigned long long)next()<<32)|next();}while(((u>>52)&0x7ff)==0x7ff);memcpy(&d,&u,8);return d;}
 if(kind==1)d=(double)(next()>>(next()&31));
 else if(kind==2){static const double scale[5]={1,10,100,1000,10000};d=(double)(next()%2000000)/scale[next()%5];}
 else d=(double)(next()>>8)/(double)(1u<<(next()%24));
 return sign?-d:d;
}
static char rows[1<<16];
typedef int (__cdecl *sprintf_fn)(char*,const char*,...);
void probe_entry(void){
 char path[1024];DWORD n=GetModuleFileNameA(0,path,sizeof path);if(!n||n>=sizeof path)ExitProcess(91);
 while(n&&path[n-1]!='\\'&&path[n-1]!='/')n--;memcpy(path+n,"vc90.manifest",14);
 ACTCTXA a={sizeof a};a.lpSource=path;HANDLE context=CreateActCtxA(&a);ULONG_PTR cookie;
 if(context==INVALID_HANDLE_VALUE||!ActivateActCtx(context,&cookie))ExitProcess(92);
 HMODULE crt=LoadLibraryA("C:\\Windows\\WinSxS\\x86_microsoft.vc90.crt_1fc8b3b9a1e18e3b_9.0.30729.9635_none_508ff82ebcbafee0\\msvcr90.dll");
 if(!crt)ExitProcess(93);sprintf_fn f=(sprintf_fn)GetProcAddress(crt,"sprintf");if(!f)ExitProcess(94);
 HANDLE out=GetStdHandle(STD_OUTPUT_HANDLE);unsigned fill=0;
 unsigned short cw=0x27f;__asm__ volatile("fldcw %0"::"m"(cw));
 for(unsigned i=0;i<COUNT_VALUE;i++){
  double d=value();char text[400];
  int r=f(text,FORMAT_TEXT,d);
  unsigned short now;__asm__ volatile("fnstcw %0":"=m"(now));if(now!=0x27f||r<1||r>360)ExitProcess(95);
  unsigned long long u;memcpy(&u,&d,8);
  if(fill+420>sizeof rows){DWORD w;if(!WriteFile(out,rows,fill,&w,0)||w!=fill)ExitProcess(96);fill=0;}
  for(int s=60;s>=0;s-=4)rows[fill++]="0123456789abcdef"[(u>>s)&15];
  rows[fill++]=' ';memcpy(rows+fill,text,(unsigned)r);fill+=(unsigned)r;rows[fill++]='\n';
 }
 if(fill){DWORD w;if(!WriteFile(out,rows,fill,&w,0)||w!=fill)ExitProcess(96);}
 ExitProcess(0);
}
'''


def runtime_text(value):
    """The runtime's form: correctly rounded %.16g, exponent widened to three digits."""
    text = "%.16g" % value
    if "e" in text:
        mantissa, exponent = text.split("e")
        sign, digits = exponent[0], exponent[1:]
        text = "%se%s%03d" % (mantissa, sign, int(digits))
    return text


def vc90_f(value, places=6):
    """VC90 "%.<places>f": 17 correctly rounded significant digits, rounded again with ties up."""
    negative = struct.pack(">d", value)[0] >> 7
    if value == 0:
        digits, exponent = "0" * 17, 0
    else:
        text = "%.16e" % abs(value)
        digits, exponent = text[0] + text[2:18], int(text[19:])
    keep = places + exponent + 1          # digits that stay
    if keep < 0:
        kept = ""
        carry = False
    else:
        padded = digits + "0" * max(0, keep - 17)
        kept, rest = padded[:keep], padded[keep:keep + 1] or "0"
        carry = rest >= "5"
    number = int(kept or "0") + (1 if carry else 0)
    whole_digits = str(number).rjust(places + 1, "0")
    text = whole_digits[:-places] + "." + whole_digits[-places:] if places else whole_digits
    return ("-" if negative else "") + text


def main():
    out = Path(sys.argv[1]).resolve()
    form = sys.argv[3] if len(sys.argv) > 3 and sys.argv[2] == "--format" else "%.16g"
    if form not in ("%.16g", "%f"):
        raise SystemExit("formats: %.16g, %f")
    model = runtime_text if form == "%.16g" else vc90_f
    out.mkdir(parents=True)
    source = (SOURCE.replace("SEED_VALUE", "0x%xu" % SEED).replace("COUNT_VALUE", "%du" % COUNT)
              .replace("FORMAT_TEXT", json.dumps(form)))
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
    with open(out / "results.txt", "wb") as sink:
        done = subprocess.run([str(out / "probe.exe")], stdin=subprocess.DEVNULL, stdout=sink, timeout=1800)
    if done.returncode:
        raise SystemExit("probe exited %d" % done.returncode)
    lines = (out / "results.txt").read_text().splitlines()
    if len(lines) != COUNT:
        raise SystemExit("truncated: %d lines" % len(lines))
    equal = 0
    differ = []
    digest = 0xcbf29ce484222325
    for line in lines:
        bits, text = line.split(" ", 1)
        value = struct.unpack(">d", bytes.fromhex(bits))[0]
        for byte in bytes.fromhex(bits)[::-1] + text.encode() + b"\0":
            digest = ((digest ^ byte) * 0x100000001b3) & 0xffffffffffffffff
        if model(value) == text:
            equal += 1
        elif len(differ) < 50:
            differ.append(dict(bits=bits, dll=text, runtime=model(value)))
    summary = dict(function="sprintf", format=form, dll="msvcr90.dll 9.0.30729.9635", control_word="0x27f",
                   seed=hex(SEED), count=COUNT, generator="xorshift32; see the probe source",
                   probe_sha256=hashlib.sha256((out / "probe.exe").read_bytes()).hexdigest(),
                   text_digest="%016x" % digest,
                   text_digest_note="FNV-1a 64 over each value's 8 little-endian bytes then its text and a NUL",
                   equal_to_runtime_form=equal, first_differences=differ)
    name = "crt_sprintf_g_reference.json" if form == "%.16g" else "crt_sprintf_f_reference.json"
    (ROOT / "manifests/windows" / name).write_text(json.dumps(summary, indent=1) + "\n")
    print(json.dumps({k: v for k, v in summary.items() if k != "first_differences"}, indent=1))
    for row in differ[:12]:
        print(row)


if __name__ == "__main__":
    main()
