/* sscanf for the game, with the behaviour of msvcr90.dll 9.0.30729.9635.
 *
 * The game passes 32-bit guest pointers: the input string, the format, and one
 * pointer per conversion. This module never touches host memory directly; it
 * reads and writes guest memory through the callbacks in guest_scanf_io, which
 * check access, so a bad guest pointer is reported instead of crashing.
 *
 * Behaviour is pinned by manifests/windows/crt_sscanf_windows_reference.json,
 * measured on the real DLL by tools/windows/capture_crt_sscanf.py.
 *
 * Not supported (reported as GUEST_SCANF_UNSUPPORTED, never guessed): wide
 * characters (%lc, %ls, %S, %C, %w...), conversions the DLL does not know (%j...),
 * and a size prefix on a conversion where its meaning was not measured.
 */
#ifndef GUEST_SCANF_H
#define GUEST_SCANF_H

#include <stdint.h>

typedef struct {
    void *context;
    /* Copy one guest byte into *value. Returns 0 if the address is not readable. */
    int (*read_byte)(void *context, uint32_t address, uint8_t *value);
    /* Copy `size` bytes to guest memory. Returns 0 if the range is not writable. */
    int (*write)(void *context, uint32_t address, const void *data, uint32_t size);
    /* The guest pointer passed as the index-th argument after the format (0-based). */
    uint32_t (*argument)(void *context, unsigned index);
} guest_scanf_io;

typedef enum {
    GUEST_SCANF_OK = 0,
    GUEST_SCANF_UNSUPPORTED = 1, /* the format uses something listed above */
    GUEST_SCANF_FAULT = 2,       /* a guest pointer could not be read or written */
} guest_scanf_status;

/* Scan the guest string at `input` with the guest format at `format`. On
 * GUEST_SCANF_OK, *result is what the DLL returns: the number of assigned
 * conversions, or -1 when the input ended before any conversion succeeded.
 * *arguments_used is how many argument pointers were consumed. */
guest_scanf_status guest_sscanf(const guest_scanf_io *io, uint32_t input, uint32_t format,
                                int32_t *result, unsigned *arguments_used);

#endif
