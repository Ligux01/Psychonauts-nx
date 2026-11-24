"""D3DXMatrixRotationQuaternion over finite quaternions, independent of the C service.

On this CPU d3dx9_40 selects its x87 routine: doubled components and each product
are stored as binary32, while sums are formed in 53-bit precision before the
final binary32 store. Inputs, intermediates and results stay finite or fail closed.
"""
import json
from pathlib import Path

from tools.graphics import d3dx_vector as V

REFERENCE = json.loads((Path(__file__).resolve().parents[2] /
                       "manifests/windows/d3dx_rotation_windows_reference.json").read_text())


def reference(quaternion, control):
    if len(quaternion) != 4 or control != 0x27f:
        raise ValueError("Unadmitted D3DX rotation state")
    if not all(map(V._finite, quaternion)):
        raise ValueError("Unadmitted non-finite D3DX quaternion")
    x, y, z, w = (V._float(word) for word in quaternion)
    single = V._single
    x2, y2, z2 = single(x + x), single(y + y), single(z + z)
    wx, wy, wz = single(w * x2), single(w * y2), single(w * z2)
    xx, xy, xz = single(x * x2), single(x * y2), single(x * z2)
    yy, yz, zz = single(y * y2), single(y * z2), single(z * z2)
    values = (single((1.0 - yy) - zz), single(xy + wz), single(xz - wy), 0.0,
              single(xy - wz), single((1.0 - xx) - zz), single(yz + wx), 0.0,
              single(xz + wy), single(yz - wx), single((1.0 - xx) - yy), 0.0,
              0.0, 0.0, 0.0, 1.0)
    if any(v != v or v in (float("inf"), float("-inf")) for v in values):
        raise ValueError("Unadmitted non-finite D3DX rotation result")
    return tuple(V._word(v) for v in values)


def digest(seed, count):
    """FNV-1a 64 over every quaternion and matrix word of the differential."""
    generator = V.Generator(seed)
    value = 0xcbf29ce484222325
    for _ in range(count):
        words = [generator.word() for _ in range(4)]
        words += reference(words, 0x27f)
        for word in words:
            for byte in word.to_bytes(4, "little"):
                value = ((value ^ byte) * 0x100000001b3) & 0xffffffffffffffff
    return value
