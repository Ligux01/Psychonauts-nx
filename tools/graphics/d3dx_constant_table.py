"""ID3DXConstantTable as reached: CTAB parsing, GetDesc and top-level GetConstant.

Measured from d3dx9_40: no CTAB returns D3DXERR_INVALIDDATA with a null table;
GetConstant returns null past the last constant. Malformed tables are not modeled.
"""
import struct

from tools.graphics.d3d9_guest_shader import operand_count

NO_TABLE = 0x88760b59
FOURCC = 0x42415443
VERSIONS = (0xfffe0200, 0xffff0200, 0xffff0101)
MAX_DWORDS = 16384


def find(base, read, access):
    """(table bytes, shader version) for the first CTAB comment, or None if none exists."""
    if not access(base, 4, 1):
        raise ValueError("Invalid shader pointer")
    version = struct.unpack("<I", read(base, 4))[0]
    if version not in VERSIONS:
        raise ValueError("Unadmitted shader version")
    index, found = 1, None
    while index < MAX_DWORDS:
        if not access(base + 4 * index, 4, 1):
            raise ValueError("Invalid shader bytecode pointer")
        token = struct.unpack("<I", read(base + 4 * index, 4))[0]
        if token == 0xffff:
            return found
        if token & 0xffff == 0xfffe:
            length = (token >> 16) & 0x7fff
            if length and found is None:
                if not access(base + 4 * (index + 1), 4 * length, 1):
                    raise ValueError("Invalid shader comment")
                if struct.unpack("<I", read(base + 4 * (index + 1), 4))[0] == FOURCC:
                    found = (read(base + 4 * (index + 2), 4 * (length - 1)), version)
            index += 1 + length
        else:
            index += 1 + operand_count(version, token)
    raise ValueError("Unterminated or oversized shader bytecode")


def parse(data, version):
    if len(data) < 28:
        raise ValueError("Short constant table")
    size, creator, table_version, count, info, _flags, target = struct.unpack_from("<7I", data, 0)
    if size != 28 or table_version != version or info + 20 * count > len(data) or (count and info < 28):
        raise ValueError("Unadmitted constant table")
    offsets = [creator, target] + [struct.unpack_from("<I", data, info + 20 * i)[0] for i in range(count)]
    if any(not 0 < offset < len(data) or data.find(b"\0", offset) < 0 for offset in offsets):
        raise ValueError("Unterminated constant table string")
    return dict(creator=creator, version=table_version, count=count, info=info)


def create(registry, args, read, write, access, allocate):
    function, out = args
    if not access(out, 4, 3):
        raise ValueError("Invalid constant table output")
    found = find(function, read, access)
    if found is None:
        write(out, bytes(4))
        return NO_TABLE
    fields = parse(*found)
    obj = registry.issue("ID3DXConstantTable", write, allocate)
    storage = allocate(len(found[0]))
    write(storage, found[0])
    registry.issued[obj].update(storage=storage, **fields)
    write(out, struct.pack("<I", obj))
    return 0


def method(registry, args, token, read, write, access):
    slot = (token & 0xffff) // 4
    record = registry.validate(args[0], "ID3DXConstantTable", slot, token, read)
    if slot <= 2:
        return registry.iunknown(args, token, read, write, access)
    if slot == 5 and len(args) == 2:
        if not access(args[1], 12, 3):
            raise ValueError("Invalid constant table descriptor")
        write(args[1], struct.pack("<3I", record["storage"] + record["creator"], record["version"], record["count"]))
        return 0
    if slot == 8 and len(args) == 3 and not args[1]:
        return record["storage"] + record["info"] + 20 * args[2] if args[2] < record["count"] else 0
    raise ValueError("Unadmitted ID3DXConstantTable method")
