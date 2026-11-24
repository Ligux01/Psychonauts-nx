/* Runs guest_sscanf on rows read from stdin, against a small fake guest memory.
 * Each line: input hex, format hex. Prints: status result slot-bytes-hex. */
#include "guest_scanf.h"

#include <stdio.h>
#include <string.h>

enum { MEMORY = 0x10000, INPUT = 0x1000, FORMAT = 0x3000, SLOTS = 0x6000, SLOT_BYTES = 32, SLOT_COUNT = 8 };
static uint8_t memory[MEMORY];

static int read_byte(void *context, uint32_t address, uint8_t *value) {
    (void)context;
    if (address >= MEMORY) return 0;
    *value = memory[address];
    return 1;
}

static int write_bytes(void *context, uint32_t address, const void *data, uint32_t size) {
    (void)context;
    if (address < SLOTS || size > MEMORY || address + size > SLOTS + SLOT_BYTES * SLOT_COUNT) return 0;
    memcpy(memory + address, data, size);
    return 1;
}

static uint32_t argument(void *context, unsigned index) {
    (void)context;
    return SLOTS + SLOT_BYTES * index;
}

static unsigned unhex(const char *text, uint8_t *out, unsigned limit) {
    unsigned n = 0;
    while (text[0] && text[1] && n < limit) {
        unsigned byte;
        if (sscanf(text, "%2x", &byte) != 1) break;
        out[n++] = (uint8_t)byte;
        text += 2;
    }
    return n;
}

int main(void) {
    static char line[65536];
    const guest_scanf_io io = {NULL, read_byte, write_bytes, argument};
    while (fgets(line, sizeof line, stdin)) {
        char input_hex[16384], format_hex[16384];
        if (sscanf(line, "%16383s %16383s", input_hex, format_hex) != 2) return 2;
        memset(memory, 0, sizeof memory);
        memset(memory + SLOTS, 0xCC, SLOT_BYTES * SLOT_COUNT);
        unhex(strcmp(input_hex, "-") ? input_hex : "", memory + INPUT, FORMAT - INPUT - 1);
        unhex(strcmp(format_hex, "-") ? format_hex : "", memory + FORMAT, SLOTS - FORMAT - 1);
        int32_t result = 0;
        unsigned used = 0;
        guest_scanf_status status = guest_sscanf(&io, INPUT, FORMAT, &result, &used);
        printf("%d %d ", (int)status, (int)result);
        for (unsigned i = 0; i < SLOT_BYTES * SLOT_COUNT; i++) printf("%02x", memory[SLOTS + i]);
        printf("\n");
    }
    return 0;
}
