"""D3DXVec4Transform over finite inputs, independent of the C service.

The D3DX40 SSE path computes each component as (w*m3i + z*m2i) + (y*m1i + x*m0i)
in binary32. Unlike the RCPSS-seeded inverse there is no CPU-specific estimate,
so a finite domain is admitted and checked against the real DLL by digest.
No MXCSR status shadow is claimed; d3dx_inverse.verify_observability rejects any
translated instruction able to observe it.
"""
import json
from pathlib import Path
import struct

REFERENCE = json.loads((Path(__file__).resolve().parents[2] /
                       "manifests/windows/d3dx_vector_windows_reference.json").read_text())


def _float(word):
    return struct.unpack("<f", struct.pack("<I", word))[0]


def _single(value):
    """Round one exact-or-double result to binary32 (double rounding is innocuous)."""
    try:
        return struct.unpack("<f", struct.pack("<f", value))[0]
    except OverflowError:
        raise ValueError("Unadmitted non-finite D3DX vector result") from None


def _word(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def _finite(word):
    return word & 0x7f800000 != 0x7f800000


def reference(vector, matrix, control, mxcsr):
    if len(vector) != 4 or len(matrix) != 16 or control != 0x27f or mxcsr & ~0x3f != 0x1f80:
        raise ValueError("Unadmitted D3DX vector transform state")
    if not all(map(_finite, (*vector, *matrix))):
        raise ValueError("Unadmitted non-finite D3DX vector input")
    v = [_float(word) for word in vector]
    m = [_float(word) for word in matrix]
    output = []
    for i in range(4):
        wz = _single(_single(v[3] * m[12 + i]) + _single(v[2] * m[8 + i]))
        yx = _single(_single(v[1] * m[4 + i]) + _single(v[0] * m[i]))
        result = _single(wz + yx)
        if result != result or result in (float("inf"), float("-inf")):
            raise ValueError("Unadmitted non-finite D3DX vector result")
        output.append(_word(result))
    return tuple(output)


class Generator:
    """xorshift32 inputs shared with the Windows and C probes."""

    def __init__(self, seed):
        self.state = seed

    def next(self):
        x = self.state
        x ^= (x << 13) & 0xffffffff
        x ^= x >> 17
        x ^= (x << 5) & 0xffffffff
        self.state = x
        return x

    def word(self):
        kind = self.next() & 7
        value = self.next()
        if kind == 0:
            return value & 0x80000000
        if kind == 1:
            return value & 0x807fffff
        return (value & 0x807fffff) | ((100 + self.next() % 57) << 23)


def digest(seed, count):
    """FNV-1a 64 over every input, matrix and output word of the differential."""
    generator = Generator(seed)
    value = 0xcbf29ce484222325
    for _ in range(count):
        words = [generator.word() for _ in range(20)]
        words += reference(words[:4], words[4:], 0x27f, 0x1f80)
        for word in words:
            for byte in word.to_bytes(4, "little"):
                value = ((value ^ byte) * 0x100000001b3) & 0xffffffffffffffff
    return value
