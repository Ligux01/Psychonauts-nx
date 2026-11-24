"""Silent OpenAL: the ten reached exports with a working device, context and sources.

The game treats a failed device open as a fatal startup error, so a device must exist.
No audio is produced; this is a placeholder until a real audio backend exists.
"""
import struct

MODULE = 0x0f030000
TOKEN_BASE = 0xfdf00000  # outside the host objects' kind families (0xfd100000 + kind * 0x10000)
DEVICE = 0x0f050100
CONTEXT = 0x0f050200
DEVICES = (b"DirectSound3D", b"DirectSound", None)
EXPORTS = (b"alcGetString", b"alcOpenDevice", b"alcCloseDevice", b"alcCreateContext", b"alcDestroyContext",
           b"alcMakeContextCurrent", b"alIsExtensionPresent", b"alGenSources", b"alDeleteSources", b"alGetError")


def token(export):
    """Guest-callable token for an admitted export, or None."""
    return TOKEN_BASE + 4 * EXPORTS.index(export) if export in EXPORTS else None


class Silent:
    def __init__(self):
        self.device = self.context = False
        self.next_source = 1
        self.name = 0

    def call(self, value, args, text, read, write, access, allocate):
        """Return word of an admitted call; args are the first three stack words."""
        slot = (value - TOKEN_BASE) // 4
        first, second = args[0], args[1]
        if value & 3 or not 0 <= slot < len(EXPORTS):
            raise ValueError("Unadmitted OpenAL export")
        if slot == 0 and first == 0 and second in (0x1004, 0x1005):
            return 0
        if slot == 0 and first == DEVICE and self.device and second == 0x1005:
            return self.name
        if slot == 1 and not self.device and (None if not first else text(first)) in DEVICES:
            self.device = True
            if not self.name:
                self.name = allocate(14)
                write(self.name, b"DirectSound3D\0")
            return DEVICE
        if slot == 2 and first == DEVICE and self.device and not self.context:
            self.device = False
            return 1
        if slot == 3 and first == DEVICE and self.device and second == 0 and not self.context:
            self.context = True
            return CONTEXT
        if slot == 4 and first == CONTEXT and self.context:
            self.context = False
            return 0
        if slot == 5 and first in (0, CONTEXT) and (not first or self.context):
            return 1
        if slot == 6 and first and text(first) is not None:
            return 0
        if slot in (7, 8) and 0 < first <= 64 and access(second, 4 * first, 3 if slot == 7 else 1):
            if slot == 7:
                for offset in range(first):
                    write(second + 4 * offset, struct.pack("<I", self.next_source))
                    self.next_source += 1
            else:
                for offset in range(first):
                    source = struct.unpack("<I", read(second + 4 * offset, 4))[0]
                    if not 0 < source < self.next_source:
                        raise ValueError("Unknown OpenAL source")
            return 0
        if slot == 9:
            return 0
        raise ValueError("Unadmitted OpenAL call")
