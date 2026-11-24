"""Guest IDirect3D{Vertex,Pixel}Shader9 objects backed by the guarded SM2 translator."""
import struct

VERSIONS = {False: (0xfffe0200,), True: (0xffff0200, 0xffff0101)}
MAX_DWORDS = 16384
PS11_OPERANDS = {0x50: 4, 0x43: 2, 0x47: 2, 0x48: 2, 0x49: 2, 0x4d: 2, 0x42: 1, 0x01: 2, 0x02: 3, 0x03: 3, 0x05: 3, 0x08: 3, 0x04: 4, 0x12: 4, 0x51: 5}


def operand_count(version, token):
    """Operands after an instruction token; ps_1_1 has no length bits, so its opcodes are listed."""
    if version != 0xffff0101:
        return (token >> 24) & 15
    if token >> 16 not in (0, 0x4000) or token & 0xffff not in PS11_OPERANDS:
        raise ValueError("Unadmitted ps_1_1 instruction")
    return PS11_OPERANDS[token & 0xffff]


def scan(base, pixel, read, access):
    """The bytecode through its END token, walking tokens without reading past it."""
    if not access(base, 4, 1) or struct.unpack("<I", read(base, 4))[0] not in VERSIONS[pixel]:
        raise ValueError("Unadmitted shader version")
    version = struct.unpack("<I", read(base, 4))[0]
    index = 1
    while index < MAX_DWORDS:
        if not access(base + 4 * index, 4, 1):
            raise ValueError("Invalid shader bytecode pointer")
        token = struct.unpack("<I", read(base + 4 * index, 4))[0]
        if token == 0xffff:
            return read(base, 4 * (index + 1))
        index += 1 + ((token >> 16) & 0x7fff if token & 0xffff == 0xfffe else operand_count(version, token))
    raise ValueError("Unterminated or oversized shader bytecode")


def create(registry, args, token, read, write, access, allocate, host):
    device, function, out = args
    pixel = token == 0xfd1801a8
    parent = registry.validate(device, "IDirect3DDevice9", 106 if pixel else 91, token, read)
    if not access(out, 4, 3):
        raise ValueError("Invalid shader output")
    data = scan(function, pixel, read, access)
    if len(registry.issued) >= registry.limit or parent["references"] == 0xffffffff:
        raise ValueError("Shader COM budget")
    handle = host.create_shader(data)
    obj = registry.issue("IDirect3DPixelShader9" if pixel else "IDirect3DVertexShader9", write, allocate)
    parent["references"] += 1

    def release():
        registry.validate(device, "IDirect3DDevice9", 2, 0xfd180008, read)
        host.release_shader(handle)
        registry.iunknown([device], 0xfd180008, read, write, access)
    registry.issued[obj].update(parent=device, host_shader=handle, bytecode=data, on_final_release=release)
    write(out, struct.pack("<I", obj))
    return 0


def get_function(bytecode, data, size_pointer, read, write, access):
    """Size query, or a copy into a buffer of exactly the reported size."""
    size = len(bytecode)
    if not access(size_pointer, 4, 3):
        raise ValueError("Invalid shader size pointer")
    if not data:
        write(size_pointer, struct.pack("<I", size))
        return 0
    if (struct.unpack("<I", read(size_pointer, 4))[0] != size or not access(data, size, 3)
            or max(data, size_pointer) < min(data + size, size_pointer + 4)):
        raise ValueError("Unadmitted shader GetFunction buffer")
    write(data, bytecode)
    return 0


def method(registry, args, token, read, write, access):
    kind = "IDirect3DPixelShader9" if token & 0xffff0000 == 0xfd220000 else "IDirect3DVertexShader9"
    slot = (token & 0xffff) // 4
    record = registry.validate(args[0], kind, slot, token, read)
    if slot <= 2:
        return registry.iunknown(args, token, read, write, access)
    if slot == 4 and len(args) == 3:
        return get_function(record["bytecode"], args[1], args[2], read, write, access)
    raise ValueError("Unadmitted shader method")
