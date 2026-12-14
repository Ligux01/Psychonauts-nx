/* VC90 _ltoa. Windows long is 32 bits, and a leading minus is used only in base 10.
 * The other radices format the original unsigned bit pattern. */
static uint32_t cpp_ltoa(uint32_t sp, uint32_t token) {
    if (!process_access(sp + 4, 12, 1)) lock_stop_at(8, token);
    uint32_t value = MEM32(sp + 4);
    const uint32_t output = MEM32(sp + 8);
    const uint32_t radix = MEM32(sp + 12);
    if (radix < 2u || radix > 36u) lock_stop_at(8, token);

    char text[33];
    char *const end = text + sizeof text;
    char *start = end;
    *--start = '\0';
    const int negative = radix == 10u && (value & 0x80000000u);
    if (negative) value = 0u - value;
    do {
        *--start = "0123456789abcdefghijklmnopqrstuvwxyz"[value % radix];
        value /= radix;
    } while (value);
    if (negative) *--start = '-';

    const uint32_t bytes = (uint32_t)(end - start);
    if (!output || !process_access(output, bytes, 2)) lock_stop_at(8, token);
    memcpy((void *)XBOX_PTR(output), start, bytes);
    return output;
}
