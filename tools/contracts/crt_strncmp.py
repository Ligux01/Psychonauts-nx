"""VC90 strncmp as measured: unsigned byte difference at the first mismatch."""

LIMIT = 1 << 20


def compare(first, second, count, read, access):
    """The return word, or an error if a byte outside the proven span would be read."""
    if count > LIMIT:
        raise ValueError("Unadmitted strncmp length")
    for offset in range(count):
        if first + offset > 0xffffffff or second + offset > 0xffffffff:
            raise ValueError("strncmp address overflow")
        if not access(first + offset, 1, 1) or not access(second + offset, 1, 1):
            raise ValueError("Invalid strncmp pointer")
        left, right = read(first + offset, 1)[0], read(second + offset, 1)[0]
        if left != right:
            return (left - right) & 0xffffffff
        if not left:
            return 0
    return 0
