"""Original synthetic PE fixtures; contains no game code or assets."""
import struct


def make_pe(bits=32, machine=None, imports=True, delay=True, relocations=True, tls=True):
    data = bytearray(0xE00)

    def put(offset, fmt, *values):
        struct.pack_into("<" + fmt, data, offset, *values)

    data[:2] = b"MZ"
    put(0x3C, "I", 0x80)
    data[0x80:0x84] = b"PE\0\0"
    machine = machine if machine is not None else (0x14C if bits == 32 else 0x8664)
    opt_size = 224 if bits == 32 else 240
    put(0x84, "HHIIIHH", machine, 3, 0, 0, 0, opt_size, 0x102 if bits == 32 else 0x22)
    opt = 0x98
    put(opt, "H", 0x10B if bits == 32 else 0x20B)
    put(opt + 4, "III", 0x200, 0xA00, 0)
    put(opt + 16, "II", 0x1000, 0x1000)
    base = 0x400000 if bits == 32 else 0x140000000
    if bits == 32:
        put(opt + 24, "II", 0x2000, base)
        put(opt + 72, "IIII", 0x100000, 0x1000, 0x100000, 0x1000)
        put(opt + 92, "I", 16)
    else:
        put(opt + 24, "Q", base)
        put(opt + 72, "QQQQ", 0x100000, 0x1000, 0x100000, 0x1000)
        put(opt + 108, "I", 16)
    put(opt + 32, "II", 0x1000, 0x200)
    put(opt + 40, "HH", 6, 0)
    put(opt + 48, "HH", 6, 0)
    put(opt + 56, "II", 0x4000, 0x200)
    put(opt + 68, "HH", 3, 0x140)
    directories = opt + (96 if bits == 32 else 112)

    def directory(index, rva, size):
        put(directories + index * 8, "II", rva, size)

    sections = [
        (b".text", 0x200, 0x1000, 0x200, 0x200, 0x60000020),
        (b".idata", 0x800, 0x2000, 0x800, 0x400, 0xC0000040),
        (b".reloc", 0x200, 0x3000, 0x200, 0xC00, 0x42000040),
    ]
    for i, (name, vs, va, rs, raw, flags) in enumerate(sections):
        put(opt + opt_size + i * 40, "8sIIIIIIHHI",
            name, vs, va, rs, raw, 0, 0, 0, 0, flags)
    data[0x200:0x400] = b"\x90" * 0x200

    def off(rva):
        return rva - 0x2000 + 0x400

    def string(rva, value):
        data[off(rva):off(rva) + len(value)] = value

    def thunks(rva, name):
        fmt, flag = ("I", 1 << 31) if bits == 32 else ("Q", 1 << 63)
        put(off(rva), fmt * 3, name, flag | 7, 0)

    if imports:
        directory(1, 0x2000, 40)
        put(off(0x2000), "5I", 0x2080, 0, 0, 0x2040, 0x20A0)
        string(0x2040, b"fixture.dll\0")
        string(0x20C0, b"\0\0FixtureImport\0")
        thunks(0x2080, 0x20C0)
        thunks(0x20A0, 0x20C0)
    if delay:
        directory(13, 0x2200, 64)
        put(off(0x2200), "8I", 1, 0x2240, 0x2250, 0x22A0, 0x2280, 0, 0, 0)
        string(0x2240, b"delayed.dll\0")
        string(0x22C0, b"\0\0DelayedImport\0")
        thunks(0x2280, 0x22C0)
        thunks(0x22A0, 0x22C0)
    if tls:
        directory(9, 0x2300, 24 if bits == 32 else 40)
        put(off(0x2300), "IIIIII" if bits == 32 else "QQQQII",
            base + 0x2340, base + 0x2344, base + 0x2350, base + 0x2360, 0, 0)
    if relocations:
        directory(5, 0x3000, 12)
        put(0xC00, "IIHH", 0x1000, 12, (3 if bits == 32 else 10) << 12 | 4, 0)
    return bytes(data)
