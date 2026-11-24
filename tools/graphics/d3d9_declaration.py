"""IDirect3DVertexDeclaration9 creation: structural checks only; draws map attributes."""
import struct


def parse(base, read, access):
    """The element bytes through D3DDECL_END, or an error outside the D3D9 layout."""
    seen = set()
    for n in range(65):
        address = base + 8 * n
        if not access(address, 8, 1):
            raise ValueError("Invalid vertex declaration pointer")
        stream, offset, kind, method, usage, index = struct.unpack("<HHBBBB", read(address, 8))
        if stream == 255:
            if not n or (offset, kind, method, usage, index) != (0, 17, 0, 0, 0):
                raise ValueError("Invalid vertex declaration end")
            return read(base, 8 * (n + 1))
        if n == 64 or stream >= 16 or kind >= 17 or method > 6 or usage > 13 or index >= 16 or (usage, index) in seen:
            raise ValueError("Unadmitted vertex declaration element")
        seen.add((usage, index))
    raise ValueError("Unterminated vertex declaration")


def create(registry, args, token, read, write, access, allocate):
    device, elements, out = args
    parent = registry.validate(device, "IDirect3DDevice9", 86, token, read)
    if not access(out, 4, 3):
        raise ValueError("Invalid vertex declaration output")
    data = parse(elements, read, access)
    if len(registry.issued) >= registry.limit or parent["references"] == 0xffffffff:
        raise ValueError("Vertex declaration COM budget")
    obj = registry.issue("IDirect3DVertexDeclaration9", write, allocate)
    parent["references"] += 1

    def release():
        registry.validate(device, "IDirect3DDevice9", 2, 0xfd180008, read)
        registry.iunknown([device], 0xfd180008, read, write, access)
    registry.issued[obj].update(parent=device, elements=data, on_final_release=release)
    write(out, struct.pack("<I", obj))
    return 0


def method(registry, args, token, read, write, access):
    slot = (token & 0xffff) // 4
    registry.validate(args[0], "IDirect3DVertexDeclaration9", slot, token, read)
    if slot <= 2:
        return registry.iunknown(args, token, read, write, access)
    raise ValueError("Unadmitted vertex declaration method")
