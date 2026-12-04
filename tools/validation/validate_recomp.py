#!/usr/bin/env python3
"""Compile original synthetic x86 through recomp-kit and compare with Unicorn."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import importlib.metadata
import json
from pathlib import Path
import platform
import random
import shutil
import struct
import subprocess
import sys
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
KIT = ROOT / "references/nfsmw-recomp/kit"
REVISION = "eb32cc42623e0e9e868b9d27423a57d5a5cba56b"
BUILD = ROOT / "build/test-work/recomp-validation"
CODE, SCRATCH, STACK, STOP, ARENA = 0x10000, 0x14000, 0x16000, 0x19000, 0x20000
ESP = STACK + 0x800
SEED = 0x50535932
# CF/PF/AF/ZF/SF/DF/OF; DF is initialized and preserved by this corpus.
FULL_FLAGS = 0xCD5
MASKS = {"logic": 0xCC5, "shl1": 0xCC5, "sar1": 0xCC5, "imul": 0xC01}
NEGATIVES = {"avx", "rdrand", "unknown_target", "timeout"}
EDGES = [(0, 0), (0xFFFFFFFF, 1), (0x7FFFFFFF, 1), (0x80000000, 0xFFFFFFFF),
         (0x80000000, 0x80000000), (0xFFFFFFFF, 0xFFFFFFFF), (1, 2), (2, 1),
         (0x7F, 0x80), (0xFFFF, 1), (0, 0xFFFFFFFF), (0x80000000, 0x7FFFFFFF)]


class ValidationError(Exception):
    pass


def command(args, cwd=BUILD, timeout=60):
    result = subprocess.run(list(map(str, args)), cwd=cwd, capture_output=True,
                            text=True, timeout=timeout)
    if result.returncode:
        raise ValidationError(f"command failed ({result.returncode}): {args}\n{result.stderr}")
    return result.stdout


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_translator():
    # Keep imports from writing __pycache__ into read-only reference trees.
    sys.dont_write_bytecode = True
    # Load under its own module name; do not shadow this project's tools package.
    sys.path.insert(0, str(KIT / "tools"))
    spec = importlib.util.spec_from_file_location("psychonauts_test_translator", KIT / "tools/recomp/translate.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_synthetic_pe(code: bytes, path: Path):
    """Original, single-section PE wrapper for the kit's existing Image reader."""
    raw_size = (len(code) + 511) & ~511
    data = bytearray(512 + raw_size)
    def put(offset, fmt, *values):
        struct.pack_into("<" + fmt, data, offset, *values)
    data[:2] = b"MZ"
    put(0x3C, "I", 0x80)
    data[0x80:0x84] = b"PE\0\0"
    put(0x84, "HHIIIHH", 0x14C, 1, 0, 0, 0, 224, 0x103)
    opt = 0x98
    put(opt, "H", 0x10B)
    put(opt + 4, "I", raw_size)
    put(opt + 16, "I", 0x1000)
    put(opt + 20, "III", 0x1000, 0, CODE - 0x1000)
    put(opt + 32, "II", 0x1000, 0x200)
    put(opt + 56, "II", (0x1000 + raw_size + 0xFFF) & ~0xFFF, 512)
    put(opt + 68, "H", 3)
    put(opt + 92, "I", 16)
    put(0x178, "8sIIIIIIHHI", b".text", len(code), 0x1000,
        raw_size, 512, 0, 0, 0, 0, 0x60000020)
    data[512:512 + len(code)] = code
    path.write_bytes(data)


def build_pipeline(optimizations):
    for tool in ("gcc", "as", "ld", "objcopy", "nm", "git"):
        if not shutil.which(tool):
            raise ValidationError("Missing tool: " + tool)
    if command(["git", "-C", KIT, "rev-parse", "HEAD"], ROOT).strip() != REVISION:
        raise ValidationError("Kit revision differs from the audited pin.")
    BUILD.mkdir(parents=True, exist_ok=True)
    command(["as", "--32", "-o", BUILD / "fixtures.o", ROOT / "tests/recomp/programs.S"])
    command(["ld", "-m", "elf_i386", "-Ttext", hex(CODE), "-e", "case_add",
             "-o", BUILD / "fixtures.elf", BUILD / "fixtures.o"])
    command(["objcopy", "-O", "binary", "-j", ".text", BUILD / "fixtures.elf", BUILD / "fixtures.bin"])
    symbols = command(["nm", "-S", "--defined-only", BUILD / "fixtures.elf"])
    functions = {}
    for line in symbols.splitlines():
        fields = line.split()
        if len(fields) == 4 and fields[2].lower() == "t":
            addr, size, _, name = fields
            if name.startswith(("case_", "helper_")):
                functions[name] = (int(addr, 16), int(size, 16))
    code = (BUILD / "fixtures.bin").read_bytes()
    write_synthetic_pe(code, BUILD / "fixtures.exe")
    T = load_translator()
    image = T.Image(str(BUILD / "fixtures.exe"))
    addrs = {a for a, _ in functions.values()}
    if addrs.intersection(T.INTRINSIC_BODY):
        raise ValidationError("Synthetic addresses collide with intrinsic replacements.")
    tr = T.Translator(image, addrs, SimpleNamespace(eager_flags=False))
    bodies, translated, rejected, continuations = [], {}, {}, {STOP}
    instructions = {}
    for name, (addr, size) in sorted(functions.items(), key=lambda item: item[1]):
        try:
            insns = image.recover(addr, addrs - {addr}, bounds=(addr, addr + size))
            if not insns:
                raise ValidationError("byte recovery returned no instructions")
            fn = T.Function(addr, name, size, insns)
            fn.measure(image)
            tr.prepare(fn, strict=True)
            body = "\n".join(tr.translate(fn))
            if "recomp_unmodelled(" in body:
                raise ValidationError("generated code contains an unsupported-instruction trap")
            bodies.append(body)
            translated[name] = addr
            instructions[name] = sorted({i.mnem for i in insns})
            for i, ins in enumerate(insns):
                if ins.mnem == "CALL":
                    continuations.add(fn.fallthrough[i])
        except (T.TranslateError, ValidationError) as exc:
            rejected[name] = str(exc)
    if any(n not in ("case_avx", "case_rdrand") for n in rejected):
        raise ValidationError("Unexpected translation failure: " + json.dumps(rejected))
    declarations = "\n".join(f"void fn_{a:08x}(X86 *c);" for a in translated.values())
    # Test-only dispatch glue; all instruction and RET semantics are kit output.
    dispatch = ['#include "x86.h"', declarations,
                "#define CALL_FN(a) fn_##a(c)", *bodies,
                "int recomp_is_call_return(uint32_t a) { switch(a) {"]
    dispatch += [f"case 0x{a:x}u: return 1;" for a in sorted(continuations)]
    dispatch += ["default: return 0; }}",
                 "int32_t recomp_index_of(uint32_t a) { switch(a) {"]
    dispatch += [f"case 0x{a:x}u: return {i};" for i, a in enumerate(translated.values())]
    dispatch += ["default: return -1; }}", "void recomp_call(X86 *c, uint32_t a) { switch(a) {"]
    dispatch += [f"case 0x{a:x}u: fn_{a:08x}(c); return;" for a in translated.values()]
    dispatch += ["default: recomp_unknown_call(c, a); }}",
                 "void recomp_jump(X86 *c, uint32_t a) { recomp_call(c,a); }"]
    (BUILD / "generated.c").write_text("\n".join(dispatch) + "\n")
    commands = []
    for opt in optimizations:
        args = ["gcc", "-std=c11", "-" + opt, "-fwrapv", "-fno-strict-aliasing",
                "-Werror=implicit-function-declaration", "-I", str(KIT / "runtime"),
                f"-DGUEST_SIZE={ARENA}", str(ROOT / "tests/recomp/native_host.c"),
                str(BUILD / "generated.c"), "-lm", "-o", str(BUILD / ("native-" + opt))]
        commands.append(args)
        command(args)
    return code, functions, translated, rejected, instructions, commands


def make_vector(name, index, seed, code):
    """Each input has its own seed, so filtering does not change any vector."""
    tag = int.from_bytes(hashlib.sha256(name.encode()).digest()[:8], "little")
    rng = random.Random(seed ^ tag ^ index)
    regs = [rng.getrandbits(32) for _ in range(8)]
    if index < len(EDGES):
        regs[0], regs[1] = EDGES[index]
    regs[4], regs[6], regs[7] = ESP, SCRATCH, SCRATCH + 0x400
    if name == "memory":
        regs[1] = index % 16
    if name == "flag_join":
        regs[2] = index % 2
    if name == "unknown_target":
        regs[0] = 0x18000
    flags = 0x202 | (rng.getrandbits(12) & FULL_FLAGS)
    if index < len(EDGES):
        flags = (flags & ~1) | (index & 1)
    cw = 0x037F
    memory = bytearray(ARENA)
    memory[CODE:CODE + len(code)] = code
    memory[SCRATCH:SCRATCH + 0x1000] = rng.randbytes(0x1000)
    memory[STACK:STACK + 0x1000] = rng.randbytes(0x1000)
    struct.pack_into("<I", memory, ESP, STOP)
    if name.startswith("x87"):
        if name == "x87_precision":
            a, b = float(2 ** (53 + index % 8)), 1.0
        elif name == "x87_round":
            a, b = (index - 6 + 0.5 if index < len(EDGES)
                    else rng.randint(-100000, 100000) + 0.5), 0.0
            cw |= (index % 4) << 10
        else:
            a, b = rng.randint(-100000, 100000) / 4, rng.randint(-100000, 100000) / 4
        struct.pack_into("<dd", memory, SCRATCH, a, b)
    return regs, flags, cw, bytes(memory)


def native_run(binary, addr, vector, timeout=2):
    regs, flags, cw, memory = vector
    payload = struct.pack("<11I", *regs, flags, cw, addr) + memory
    try:
        result = subprocess.run([str(binary)], input=payload, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"error": "timeout"}
    if result.returncode:
        return {"error": "native_exit", "exit_code": result.returncode,
                "diagnostic": result.stderr.decode("ascii", "replace")[:1000]}
    if len(result.stdout) != 52 + ARENA:
        return {"error": "native_protocol", "bytes": len(result.stdout)}
    return {"state": list(struct.unpack("<13I", result.stdout[:52])), "memory": result.stdout[52:]}


def oracle_run(addr, vector):
    from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_32
    from unicorn import x86_const as U
    regs, flags, cw, memory = vector
    u = Uc(UC_ARCH_X86, UC_MODE_32)
    u.mem_map(0, ARENA)
    u.mem_write(0, memory)
    ids = [getattr(U, "UC_X86_REG_" + n) for n in ("EAX","ECX","EDX","EBX","ESP","EBP","ESI","EDI")]
    for reg, value in zip(ids, regs):
        u.reg_write(reg, value)
    u.reg_write(U.UC_X86_REG_EFLAGS, flags)
    u.reg_write(U.UC_X86_REG_FPCW, cw)
    u.reg_write(U.UC_X86_REG_FPSW, 0)
    u.reg_write(U.UC_X86_REG_FPTAG, 0xFFFF)
    try:
        u.emu_start(addr, STOP, timeout=1_000_000, count=10000)
    except UcError as exc:
        return {"error": "oracle_error", "diagnostic": str(exc)}
    eip = u.reg_read(U.UC_X86_REG_EIP)
    if eip != STOP:
        return {"error": "oracle_did_not_return", "eip": eip}
    state = [u.reg_read(reg) for reg in ids]
    state += [u.reg_read(U.UC_X86_REG_EFLAGS), eip, u.reg_read(U.UC_X86_REG_FPCW),
              (u.reg_read(U.UC_X86_REG_FPSW) >> 11) & 7, u.reg_read(U.UC_X86_REG_FPTAG)]
    return {"state": state, "memory": bytes(u.mem_read(0, ARENA))}


def compare(native, oracle, mask):
    if "error" in native or "error" in oracle:
        return {"native_error": native.get("error"), "oracle_error": oracle.get("error"),
                "native_exit_code": native.get("exit_code"),
                "diagnostic": native.get("diagnostic", oracle.get("diagnostic", ""))}
    deltas = {}
    labels = ["eax","ecx","edx","ebx","esp","ebp","esi","edi","eflags","eip","fpu_cw","fpu_top","fpu_tag"]
    for index, label in enumerate(labels):
        a, b = native["state"][index], oracle["state"][index]
        if index == 8:
            a, b = a & mask, b & mask
        if a != b:
            deltas[label] = {"native": a, "oracle": b}
    if native["memory"] != oracle["memory"]:
        first = next(i for i, (a,b) in enumerate(zip(native["memory"], oracle["memory"])) if a != b)
        deltas["memory"] = {"first_address": first,
                            "native_hex": native["memory"][first:first+16].hex(),
                            "oracle_hex": oracle["memory"][first:first+16].hex()}
    return deltas


def run_validation(random_count=64, seed=SEED, optimizations=("O0","O2"),
                   profile="all", case=None, vector_index=None):
    import capstone
    import unicorn
    watched = [KIT / "tools/recomp/translate.py", KIT / "runtime/x86.h",
               ROOT / "tests/recomp/programs.S", ROOT / "tests/recomp/native_host.c"]
    hashes = {str(p.relative_to(ROOT)): digest(p) for p in watched}
    report = {
        "schema_version": 1, "kit_revision": REVISION, "seed": seed,
        "random_count": random_count, "edge_count": len(EDGES), "profile": profile,
        "versions": {"python": platform.python_version(), "machine": platform.machine(),
                     "capstone_binding": capstone.__version__, "capstone_distribution": importlib.metadata.version("capstone"),
                     "capstone_c_api": list(capstone.cs_version()),
                     "unicorn": unicorn.__version__, "pefile": importlib.metadata.version("pefile"),
                     "gcc": command(["gcc", "--version"], ROOT).splitlines()[0]},
        "source_hashes": hashes, "results": [], "negative_controls": [],
        "translation_rejections": {}, "pipeline_error": None,
    }
    try:
        code, functions, translated, rejected, instructions, commands = build_pipeline(optimizations)
        report["translation_rejections"] = rejected
        report["compile_commands"] = commands
        report["fixture_sha256"] = hashlib.sha256(code).hexdigest()
        report["generated_sha256"] = digest(BUILD / "generated.c")
        report["native_sha256"] = {opt: digest(BUILD / ("native-" + opt)) for opt in optimizations}
        names = [n[5:] for n in functions if n.startswith("case_") and n[5:] not in NEGATIVES]
        if profile == "baseline":
            names.remove("x87_precision")
        if case is not None:
            if case not in names:
                raise ValidationError("Unknown or excluded --case: " + case)
            names = [case]
        for opt in optimizations:
            binary = BUILD / ("native-" + opt)
            for name in names:
                row = {"case": name, "optimization": opt, "passed": 0, "failed": 0,
                       "errors": 0, "flag_mask": MASKS.get(name,FULL_FLAGS),
                       "instructions": instructions["case_"+name], "examples": []}
                indices = [vector_index] if vector_index is not None else range(len(EDGES)+random_count)
                for index in indices:
                    vector = make_vector(name, index, seed, code)
                    native = native_run(binary, translated["case_"+name], vector)
                    oracle = oracle_run(translated["case_"+name], vector)
                    delta = compare(native, oracle, row["flag_mask"])
                    key = "errors" if ("error" in native or "error" in oracle) else ("failed" if delta else "passed")
                    row[key] += 1
                    if delta and len(row["examples"]) < 3:
                        if name == "x87_precision" and "memory" in native and "memory" in oracle:
                            out = vector[0][7]
                            delta["fp_result"] = {
                                "native": struct.unpack_from("<d", native["memory"], out)[0],
                                "oracle": struct.unpack_from("<d", oracle["memory"], out)[0],
                            }
                        row["examples"].append({"vector": index, "seed": seed,
                                                "input_regs": vector[0], "input_flags": vector[1],
                                                "fpu_cw": vector[2], "delta": delta})
                report["results"].append(row)
            for name in ("unknown_target", "timeout"):
                vector = make_vector(name, 0, seed, code)
                outcome = native_run(binary, translated["case_"+name], vector, timeout=0.2)
                expected = (outcome.get("error") == "timeout" if name == "timeout"
                            else outcome.get("exit_code") == 70 and
                            outcome.get("diagnostic", "").startswith("unknown_call:"))
                report["negative_controls"].append({"case": name, "optimization": opt,
                                                    "expected_failure_observed": expected, **outcome})
        report["references_unchanged"] = all(digest(p) == hashes[str(p.relative_to(ROOT))] for p in watched)
    except (ValidationError, OSError, subprocess.TimeoutExpired) as exc:
        report["pipeline_error"] = str(exc)
    report["totals"] = {key: sum(row[key] for row in report["results"]) for key in ("passed","failed","errors")}
    report["success"] = not (
        report["pipeline_error"] or report["totals"]["failed"] or report["totals"]["errors"]
        or not report.get("references_unchanged")
        or set(report["translation_rejections"]) != {"case_avx","case_rdrand"}
        or any(not row["expected_failure_observed"] for row in report["negative_controls"])
    )
    BUILD.mkdir(parents=True, exist_ok=True)
    (BUILD / ("results-" + profile + ".json")).write_text(json.dumps(report,indent=2)+"\n")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--random-count", type=int, default=64)
    parser.add_argument("--seed", type=lambda s:int(s,0), default=SEED)
    parser.add_argument("--profile", choices=("all","baseline"), default="all")
    parser.add_argument("--optimization", choices=("O0","O2"), action="append")
    parser.add_argument("--case")
    parser.add_argument("--vector", type=int)
    args = parser.parse_args(argv)
    if args.random_count < 0 or args.vector is not None and args.vector < 0:
        parser.error("counts and vector indices must be nonnegative")
    try:
        report = run_validation(args.random_count,args.seed,args.optimization or ("O0","O2"),
                                args.profile,args.case,args.vector)
    except ImportError as exc:
        print("Missing dependency; install requirements-recomp.txt: " + str(exc),file=sys.stderr)
        return 2
    except (ValidationError, OSError, subprocess.TimeoutExpired) as exc:
        print("Validation setup failed: " + str(exc), file=sys.stderr)
        return 2
    print(json.dumps({k:report[k] for k in ("totals","translation_rejections","pipeline_error","success")},indent=2))
    print("Report: " + str(BUILD / ("results-" + args.profile + ".json")))
    return 0 if report["success"] else 1


if __name__ == "__main__":
    sys.exit(main())
