"""Reached finite VC90 _CIatan2 pairs; the native bridge computes with libm.

Only (y, x) pairs captured from the real DLL are admitted, and each captured
result must be exactly representable as a double because that is what the
native x87 model stores.
"""
import json
from pathlib import Path
import struct

from tools.contracts.crt_trig_contract import extended

PATH = Path(__file__).resolve().parents[2] / "manifests/windows/crt_atan2_windows_reference.json"
ROWS = json.loads(PATH.read_text())["rows"] if PATH.exists() else []


def double_bits(word):
    return struct.unpack("<Q", struct.pack("<d", struct.unpack("<f", struct.pack("<I", word))[0]))[0]


def result(row):
    return (int(row["extended_hi"] + row["extended_lo"], 16), int(row["extended_se"], 16))


def result_double_bits(row):
    mantissa, se = result(row)
    if not mantissa and not se & 0x7fff:
        return (se >> 15) << 63
    if mantissa & 0x7ff or not mantissa >> 63:
        raise ValueError("Captured atan2 result is not a normal double")
    exponent = (se & 0x7fff) - 16383 + 1023
    if not 0 < exponent < 2047:
        raise ValueError("Captured atan2 result is outside the double range")
    return (se >> 15) << 63 | exponent << 52 | ((mantissa >> 11) & ((1 << 52) - 1))


TABLE = {(extended(double_bits(int(row["y"], 16))), extended(double_bits(int(row["x"], 16)))): result(row)
         for row in ROWS}


def reference(y, x, control):
    if control != 0x27f or (tuple(y), tuple(x)) not in TABLE:
        raise ValueError("Unadmitted atan2 input/control")
    return TABLE[tuple(y), tuple(x)]


def config():
    pairs = ",".join("0x%016xull,0x%016xull" % (double_bits(int(r["y"], 16)), double_bits(int(r["x"], 16)))
                     for r in ROWS)
    return "#define CPP_ATAN2_INPUTS " + pairs
