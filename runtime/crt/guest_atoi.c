/* VC90 (msvcr90.dll 9.0.30729) atoi, C locale, checked against measurements from the real
 * DLL (manifests/windows/crt_atoi_windows_reference.json).
 *
 * White space (space, tab, line feed, vertical tab, form feed, carriage return), one
 * optional sign, then decimal digits. A value out of range gives INT_MAX or INT_MIN and
 * errno ERANGE. Anything else, including no digits at all, gives what was read so far. */
#include "guest_atoi.h"

guest_atoi_result guest_atoi(const char *text)
{
    const unsigned char *p = (const unsigned char *)text;
    while (*p == ' ' || (*p >= '\t' && *p <= '\r'))
        p++;
    const int negative = *p == '-';
    if (*p == '-' || *p == '+')
        p++;
    /* The magnitude limit is 2^31 for a negative number and 2^31 - 1 otherwise. */
    const uint64_t limit = negative ? 0x80000000u : 0x7fffffffu;
    uint64_t magnitude = 0;
    int overflow = 0;
    for (; *p >= '0' && *p <= '9'; p++) {
        magnitude = magnitude * 10u + (uint64_t)(*p - '0');
        if (magnitude > limit) {
            overflow = 1;
            magnitude = limit; /* stays saturated for the remaining digits */
        }
    }
    guest_atoi_result result;
    result.errno_value = overflow ? 34 : 0;
    result.value = negative ? (int32_t)(0u - (uint32_t)magnitude) : (int32_t)magnitude;
    return result;
}
