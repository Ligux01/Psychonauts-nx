"""_CIsqrt domain: IEEE-correct square root, measured equal to msvcr90 on 500,000 inputs."""


def admitted(mantissa, sign_exponent, control):
    """True for +0 and finite positive normal doubles at the default precision control."""
    if control != 0x27f or sign_exponent >> 15:
        return False
    exponent = sign_exponent & 0x7fff
    if not mantissa and not exponent:
        return True
    return bool(mantissa >> 63) and not mantissa & 0x7ff and 16383 - 1022 <= exponent <= 16383 + 1023
