#ifndef PSYCHONAUTS_GUEST_STRTOD_H
#define PSYCHONAUTS_GUEST_STRTOD_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint64_t bits;
    size_t end;
    int errno_value; /* Zero leaves VC90 errno unchanged. */
} guest_strtod_result;

/* VC90 strtod in the game's C locale. Input must be a readable C string. */
guest_strtod_result guest_strtod(const char *text);

#endif
