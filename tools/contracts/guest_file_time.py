"""Windows FILETIME from a host modification time; 100 ns ticks since 1601."""
EPOCH_DELTA = 116444736000000000


def filetime(mtime_ns):
    if mtime_ns < 0:
        raise ValueError("Unadmitted pre-epoch file time")
    value = mtime_ns // 100 + EPOCH_DELTA
    return value & 0xffffffff, value >> 32
