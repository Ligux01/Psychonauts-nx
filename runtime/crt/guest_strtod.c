#include "guest_strtod.h"

typedef unsigned __int128 wide_uint;

typedef struct {
    uint64_t high;
    uint16_t low;
    int exponent;
} power10;

#define VC90_ERANGE 34
#define DOUBLE_FRACTION_MASK UINT64_C(0x000fffffffffffff)
#define DOUBLE_INFINITY UINT64_C(0x7ff0000000000000)
#define DOUBLE_SIGN UINT64_C(0x8000000000000000)

/* Normalized powers of ten, with their significands rounded to 80 bits
 * (nearest, ties to even). Each row is one octal digit of a decimal exponent:
 * +/-1 through +/-7, +/-8 through +/-56, +/-64 through +/-448. */
static const power10 powers[2][3][7] = {
    {
        {
            {UINT64_C(0xa000000000000000), 0x0000, 3},
            {UINT64_C(0xc800000000000000), 0x0000, 6},
            {UINT64_C(0xfa00000000000000), 0x0000, 9},
            {UINT64_C(0x9c40000000000000), 0x0000, 13},
            {UINT64_C(0xc350000000000000), 0x0000, 16},
            {UINT64_C(0xf424000000000000), 0x0000, 19},
            {UINT64_C(0x9896800000000000), 0x0000, 23},
        },
        {
            {UINT64_C(0xbebc200000000000), 0x0000, 26},
            {UINT64_C(0x8e1bc9bf04000000), 0x0000, 53},
            {UINT64_C(0xd3c21bcecceda100), 0x0000, 79},
            {UINT64_C(0x9dc5ada82b70b59d), 0xf020, 106},
            {UINT64_C(0xeb194f8e1ae525fd), 0x5dd0, 132},
            {UINT64_C(0xaf298d050e4395d6), 0x9671, 159},
            {UINT64_C(0x82818f1281ed449f), 0xbff9, 186},
        },
        {
            {UINT64_C(0xc2781f49ffcfa6d5), 0x3cbf, 212},
            {UINT64_C(0x93ba47c980e98cdf), 0xc66f, 425},
            {UINT64_C(0xe070f78d3927556a), 0x85bc, 637},
            {UINT64_C(0xaa7eebfb9df9de8d), 0xddbc, 850},
            {UINT64_C(0x81842f29f2cce375), 0xe6a1, 1063},
            {UINT64_C(0xc4c5e310aef8aa17), 0x1028, 1275},
            {UINT64_C(0x957a4ae1ebf7f3d3), 0xa7eb, 1488},
        },
    },
    {
        {
            {UINT64_C(0xcccccccccccccccc), 0xcccd, -4},
            {UINT64_C(0xa3d70a3d70a3d70a), 0x3d71, -7},
            {UINT64_C(0x83126e978d4fdf3b), 0x645a, -10},
            {UINT64_C(0xd1b71758e219652b), 0xd3c3, -14},
            {UINT64_C(0xa7c5ac471b478423), 0x0fd0, -17},
            {UINT64_C(0x8637bd05af6c69b5), 0xa640, -20},
            {UINT64_C(0xd6bf94d5e57a42bc), 0x3d33, -24},
        },
        {
            {UINT64_C(0xabcc77118461cefc), 0xfdc2, -27},
            {UINT64_C(0xe69594bec44de15b), 0x4c2f, -54},
            {UINT64_C(0x9abe14cd44753b52), 0xc492, -80},
            {UINT64_C(0xcfb11ead453994ba), 0x67de, -107},
            {UINT64_C(0x8b61313bbabce2c6), 0x2324, -133},
            {UINT64_C(0xbb127c53b17ec159), 0x5561, -160},
            {UINT64_C(0xfb158592be068d2e), 0xeed7, -187},
        },
        {
            {UINT64_C(0xa87fea27a539e9a5), 0x3f24, -213},
            {UINT64_C(0xddd0467c64bce4a0), 0xac7d, -426},
            {UINT64_C(0x91ff83775423cc06), 0x7b63, -638},
            {UINT64_C(0xc0314325637a1939), 0xfa91, -851},
            {UINT64_C(0xfd00b897478238d0), 0x8921, -1064},
            {UINT64_C(0xa686e3e8b11b0857), 0x88dc, -1276},
            {UINT64_C(0xdb377599b6074244), 0x84c6, -1489},
        },
    },
};

/* VC90 keeps the top six 16-bit columns of the product. Lower columns do
 * not contribute carries. Round back to 80 bits before the next multiply. */
static wide_uint scale(wide_uint mantissa, int *exponent, const power10 *power)
{
    wide_uint factor = ((wide_uint)power->high << 16) | power->low;
    wide_uint product = 0;
    for (unsigned i = 0; i < 5; ++i) {
        uint32_t left = (uint16_t)(mantissa >> (16 * i));
        for (unsigned j = 4 - i; j < 5; ++j) {
            uint32_t right = (uint16_t)(factor >> (16 * j));
            product += (wide_uint)(left * right) << (16 * (i + j - 4));
        }
    }
    *exponent += power->exponent + 1;
    if (product < ((wide_uint)1 << 95)) {
        product <<= 1;
        --*exponent;
    }
    unsigned remainder = (uint16_t)product;
    mantissa = product >> 16;
    if (remainder > 0x8000 || (remainder == 0x8000 && (mantissa & 1)))
        ++mantissa;
    if (mantissa == ((wide_uint)1 << 80)) {
        mantissa >>= 1;
        ++*exponent;
    }
    return mantissa;
}

static uint64_t round_down_at_half(wide_uint mantissa, unsigned shift)
{
    wide_uint half = (wide_uint)1 << (shift - 1);
    return (uint64_t)(mantissa >> shift) + ((mantissa & ((half << 1) - 1)) > half);
}

static uint64_t to_binary64(wide_uint mantissa, int64_t decimal_exponent)
{
    /* The retained decimal mantissa is at least 1 and at most 10^24. */
    if (decimal_exponent > 308)
        return DOUBLE_INFINITY;
    if (decimal_exponent < -350)
        return 0;

    int exponent = 79;
    while (mantissa < ((wide_uint)1 << 79)) {
        mantissa <<= 1;
        --exponent;
    }
    unsigned negative = decimal_exponent < 0;
    unsigned magnitude = negative ? -decimal_exponent : decimal_exponent;
    for (unsigned place = 0; magnitude; ++place, magnitude >>= 3) {
        unsigned digit = magnitude & 7;
        if (digit)
            mantissa = scale(mantissa, &exponent, &powers[negative][place][digit - 1]);
    }
    if (exponent < -1076)
        return 0;
    if (exponent < -1022) {
        /* The DLL shifts relative to exponent -1023, rounds to 53 bits,
         * then discards another bit when packing a subnormal fraction. */
        unsigned shift = 27 + (-1023 - exponent);
        return round_down_at_half(mantissa, shift) >> 1;
    }
    uint64_t significand = round_down_at_half(mantissa, 27);
    if (significand == (UINT64_C(1) << 53))
        ++exponent;
    if (exponent > 1023)
        return DOUBLE_INFINITY;
    return ((uint64_t)(exponent + 1023) << 52) | (significand & DOUBLE_FRACTION_MASK);
}

static int decimal_digit(unsigned char c)
{
    return c >= '0' && c <= '9';
}

guest_strtod_result guest_strtod(const char *text)
{
    const char *p = text;
    while (*p == ' ' || (*p >= '\t' && *p <= '\r'))
        ++p;
    uint64_t sign = *p == '-' ? DOUBLE_SIGN : 0;
    if (*p == '+' || *p == '-')
        ++p;

    wide_uint mantissa = 0;
    int64_t exponent = 0;
    unsigned retained = 0;
    int seen_digit = 0;
    int fractional = 0;
    /* The DLL retains 24 significant digits and uses the next digit to round.
     * Leading zeroes shift the decimal point without using significant digits. */
    while (decimal_digit(*p) || (*p == '.' && !fractional)) {
        unsigned char c = *p++;
        if (c == '.') {
            fractional = 1;
            continue;
        }
        seen_digit = 1;
        exponent -= fractional;
        unsigned digit = c - '0';
        if (!digit && !retained)
            continue;
        if (retained < 24) {
            mantissa = mantissa * 10 + digit;
            ++retained;
        } else {
            if (retained == 24) {
                mantissa += digit >= 5;
                ++retained;
            }
            ++exponent;
        }
    }

    if (!seen_digit)
        return (guest_strtod_result){0};
    if (*p == 'e' || *p == 'E' || *p == 'd' || *p == 'D') {
        const char *q = p + 1;
        int negative = *q == '-';
        if (*q == '+' || *q == '-')
            ++q;
        if (decimal_digit(*q)) {
            int magnitude = 0;
            do {
                if (magnitude <= 5200) {
                    magnitude = magnitude * 10 + (*q - '0');
                    if (magnitude > 5200)
                        magnitude = 5201;
                }
                ++q;
            } while (decimal_digit(*q));
            exponent += negative ? -magnitude : magnitude;
            p = q;
        }
    }

    size_t end = (size_t)(p - text);
    if (!mantissa)
        return (guest_strtod_result){sign, end, 0};
    uint64_t bits = to_binary64(mantissa, exponent);
    if (!bits)
        return (guest_strtod_result){0, end, VC90_ERANGE};
    return (guest_strtod_result){bits | sign, end, bits == DOUBLE_INFINITY ? VC90_ERANGE : 0};
}
