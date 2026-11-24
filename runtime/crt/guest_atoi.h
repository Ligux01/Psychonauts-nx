#ifndef PSYCHONAUTS_GUEST_ATOI_H
#define PSYCHONAUTS_GUEST_ATOI_H

#include <stdint.h>

typedef struct {
    int32_t value;
    int errno_value; /* Zero leaves VC90 errno unchanged; 34 is ERANGE. */
} guest_atoi_result;

/* VC90 atoi in the game's C locale. Input must be a readable C string. */
guest_atoi_result guest_atoi(const char *text);

#endif
