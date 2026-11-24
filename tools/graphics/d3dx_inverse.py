"""D3DX40 SSE D3DXMatrixInverse over finite inputs, independent of the C service.

PROGRAM transcribes the operation order of d3dx9_40.dll RVA 0x3E2065, which fixes
the binary32 result bits. The RCPSS seed comes from the hardware-measured table
(tools/windows/capture_rcpss.py). The real-DLL digest in test_d3dx_inverse validates both.
Singular, non-finite or unmeasured-seed cases raise. No MXCSR status shadow is
claimed, so instructions able to observe it are rejected before admission.
"""
import json
import math
from pathlib import Path
import re
import struct

_ROOT = Path(__file__).resolve().parents[2]
REFERENCE = json.loads((_ROOT / "manifests/windows/d3dx_inverse_windows_reference.json").read_text())
INPUT = tuple(int(word, 16) for word in REFERENCE["input_u32"])
OUTPUT = tuple(int(word, 16) for word in REFERENCE["matrix_u32"])
DETERMINANT = int(REFERENCE["determinant_u32"], 16)
PROJECTION_REFERENCE = json.loads((_ROOT /
    "manifests/windows/d3dx_projection_inverse_windows_reference.json").read_text())
PROJECTION_INPUT = tuple(int(word, 16) for word in PROJECTION_REFERENCE["input_u32"])
PROJECTION_OUTPUT = tuple(int(word, 16) for word in PROJECTION_REFERENCE["matrix_u32"])
PROJECTION_DETERMINANT = int(PROJECTION_REFERENCE["determinant_u32"], 16)
_HEADER = (_ROOT / "runtime/guest/d3dx_rcpss_table.h").read_text()
RCPSS_MAX_EXPONENT = int(re.search(r"CPP_RCPSS_MAX_EXPONENT (\d+)u", _HEADER)[1])
RCPSS_TABLE = tuple(int(word, 16) for word in re.findall(r"0x([0-9a-f]{8})u", _HEADER))
# No status shadow is claimed. These instructions could expose/reset MXCSR,
# so even their static admission is rejected while this bounded service is on.
STATE_INSTRUCTIONS = frozenset((
    "ldmxcsr", "stmxcsr", "vldmxcsr", "vstmxcsr", "fxsave", "fxsave64",
    "fxrstor", "fxrstor64", "xsave", "xsave64", "xsaveopt", "xsaveopt64",
    "xsavec", "xsavec64", "xsaves", "xsaves64", "xrstor", "xrstor64",
    "xrstors", "xrstors64",
))
PROGRAM = tuple(line.split() for line in """
zero 0
inlo 2 2
inlo 4 10
inhi 2 6
inhi 4 14
inlo 3 8
inlo 1 0
inhi 3 12
inhi 1 4
copy 5 2
shufps 5 4 136
shufps 4 2 221
copy 2 4
mulps 2 5
shufps 2 2 177
copy 6 2
shufps 6 6 78
copy 7 3
shufps 3 1 221
shufps 1 7 136
copy 7 3
mulps 3 6
mulps 6 1
save 13 6
copy 6 7
mulps 7 2
mulps 2 1
subps 3 7
copy 7 6
mulps 7 5
shufps 5 5 78
shufps 7 7 177
save 12 2
copy 2 4
mulps 2 7
addps 2 3
copy 3 7
shufps 7 7 78
mulps 3 1
save 11 3
copy 3 4
mulps 3 7
mulps 7 1
subps 2 3
copy 3 6
shufps 3 3 78
mulps 3 4
shufps 3 3 177
save 10 7
copy 7 5
mulps 5 3
addps 5 2
copy 2 3
shufps 3 3 78
mulps 2 1
save 9 4
copy 4 7
mulps 7 3
mulps 3 1
subps 5 7
subps 3 2
copy 2 1
mulps 1 5
shufps 3 3 78
copy 7 1
shufps 1 1 78
save 14 5
addps 1 7
copy 5 1
shufps 1 1 177
addss 1 5
save 15 1
copy 5 6
mulps 5 2
shufps 5 5 177
copy 7 5
shufps 5 5 78
save 8 4
load 4 9
save 7 6
copy 6 4
mulps 6 7
addps 6 3
copy 3 4
mulps 3 5
subps 3 6
copy 6 4
mulps 6 2
shufps 6 6 177
save 6 5
load 5 7
save 5 7
copy 7 6
mulps 7 5
addps 7 3
copy 3 6
shufps 3 3 78
save 4 4
copy 4 5
mulps 5 3
save 3 4
copy 4 6
copy 6 7
subps 6 5
load 5 13
load 7 12
subps 5 7
shufps 5 5 78
load 7 8
mulps 4 7
mulps 3 7
subps 5 4
mulps 2 7
addps 3 5
shufps 2 2 177
copy 4 2
shufps 4 4 78
load 5 4
save 2 6
copy 6 5
mulps 5 2
mulps 6 4
addps 5 3
copy 3 4
copy 4 5
subps 4 6
load 5 10
load 6 11
subps 5 6
shufps 5 5 78
load 6 5
mulps 6 7
subps 6 5
load 5 6
mulps 7 5
subps 6 7
load 5 3
mulps 2 5
mulps 5 3
subps 6 2
copy 2 5
addps 2 6
check
load 6 2
copy 0 1
detout 0
copy 0 1
load 1 14
copy 3 0
rcpss 0
copy 5 0
mulss 0 0
mulss 3 0
addss 5 5
subss 5 3
shufps 5 5 0
mulps 1 5
outlo 0 1
outhi 2 1
mulps 4 5
outlo 4 4
outhi 6 4
mulps 6 5
outlo 8 6
outhi 10 6
mulps 5 2
outlo 12 5
outhi 14 5
""".strip().splitlines())


def verify_observability(instructions):
    for instruction in instructions:
        if instruction.mnemonic in STATE_INSTRUCTIONS:
            raise ValueError("D3DX inverse requires an MXCSR-unobservable prefix: "
                             f"{instruction.mnemonic} at {instruction.address:#x}")


def _float(word):
    return struct.unpack("<f", struct.pack("<I", word))[0]


def _word(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def _single(value):
    """Round to binary32, keeping overflow and NaN as IEEE values, not exceptions."""
    try:
        return struct.unpack("<f", struct.pack("<f", value))[0]
    except OverflowError:
        return math.copysign(math.inf, value)


def _finite(word):
    return word & 0x7f800000 != 0x7f800000


def rcpss(word):
    exponent = (word >> 23) & 255
    if not 1 <= exponent <= RCPSS_MAX_EXPONENT:
        raise ValueError("Unmeasured RCPSS exponent")
    return ((RCPSS_TABLE[(word >> 12) & 2047] - ((exponent - 127) << 23)) & 0xffffffff) | (word & 0x80000000)


def _execute(source):
    x = [[0.0] * 4 for _ in range(8)]
    s = [[0.0] * 4 for _ in range(16)]
    out = [0.0] * 16
    det = 0.0
    arithmetic = dict(mul=lambda a, b: a * b, add=lambda a, b: a + b, sub=lambda a, b: a - b)
    for name, *arguments in PROGRAM:
        a, b, *rest = [int(v) for v in arguments] + [0, 0]
        if name == "zero":
            x[a] = [0.0] * 4
        elif name == "copy":
            x[a] = list(x[b])
        elif name == "load":
            x[a] = list(s[b])
        elif name == "save":
            s[a] = list(x[b])
        elif name[:3] in arithmetic and name[3:] == "ps":
            f = arithmetic[name[:3]]
            x[a] = [_single(f(p, q)) for p, q in zip(x[a], x[b])]
        elif name[:3] in arithmetic and name[3:] == "ss":
            x[a][0] = _single(arithmetic[name[:3]](x[a][0], x[b][0]))
        elif name == "shufps":
            imm = rest[0]
            x[a] = [x[a][imm & 3], x[a][(imm >> 2) & 3], x[b][(imm >> 4) & 3], x[b][(imm >> 6) & 3]]
        elif name == "inlo":
            x[a][:2] = source[b:b + 2]
        elif name == "inhi":
            x[a][2:] = source[b:b + 2]
        elif name == "outlo":
            out[a:a + 2] = x[b][:2]
        elif name == "outhi":
            out[a:a + 2] = x[b][2:]
        elif name == "detout":
            det = x[a][0]
        elif name == "rcpss":
            x[a][0] = _float(rcpss(_word(x[a][0])))
        elif name == "check":
            if not x[1][0] != 0.0 or x[1][0] != x[1][0]:
                raise ValueError("Unadmitted singular D3DX inverse")
        else:
            raise AssertionError(name)
    return out, det


def reference(words, control, mxcsr):
    if len(words) != 16 or control != 0x27f or mxcsr & ~0x3f != 0x1f80:
        raise ValueError("Unadmitted inverse matrix or FP control")
    if not all(map(_finite, words)):
        raise ValueError("Unadmitted non-finite inverse matrix")
    out, det = _execute([_float(word) for word in words])
    output, determinant = tuple(map(_word, out)), _word(det)
    if not all(map(_finite, (*output, determinant))):
        raise ValueError("Unadmitted non-finite inverse result")
    # Both captures set the precision flag; it cannot be observed (see above).
    return output, determinant, mxcsr | 0x20
