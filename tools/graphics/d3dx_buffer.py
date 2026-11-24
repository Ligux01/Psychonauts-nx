"""ID3DXBuffer as the game uses it: a bounded guest allocation with pointer and size."""
import struct

LIMIT = 1048576


def create(registry, args, write, access, allocate):
    size, out = args
    if not 0 < size <= LIMIT or not access(out, 4, 3):
        raise ValueError("Unadmitted D3DX buffer request")
    obj = registry.issue("ID3DXBuffer", write, allocate)
    registry.issued[obj].update(storage=allocate(size), size=size)
    write(out, struct.pack("<I", obj))
    return 0


def method(registry, args, token, read, write, access):
    slot = (token & 0xffff) // 4
    record = registry.validate(args[0], "ID3DXBuffer", slot, token, read)
    if slot <= 2:
        return registry.iunknown(args, token, read, write, access)
    if len(args) == 1 and slot == 3:
        return record["storage"]
    if len(args) == 1 and slot == 4:
        return record["size"]
    raise ValueError("Unadmitted ID3DXBuffer method")
