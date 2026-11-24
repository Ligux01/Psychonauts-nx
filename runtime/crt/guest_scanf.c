/* sscanf for the game, with the behaviour of msvcr90.dll 9.0.30729.9635. See guest_scanf.h.
 *
 * Each rule below that differs from what a reader might expect cites the measured row in
 * manifests/windows/crt_sscanf_windows_reference.json as  input | format -> result.
 */
#include "guest_scanf.h"

#include <stdlib.h>
#include <string.h>

enum { END_OF_INPUT = -1 };
enum { MAX_STRING = 1u << 20 }; /* longest input or format accepted; longer is a fault */
enum { MAX_FLOAT_TEXT = 512 };  /* longest number text converted; longer is unsupported */

typedef struct {
    const guest_scanf_io *io;
    uint32_t start;    /* guest address of the input */
    uint32_t consumed; /* characters consumed so far, what %n reports */
    int fault;
} input_reader;

typedef struct {
    const guest_scanf_io *io;
    uint32_t address; /* guest address of the next format character */
    uint32_t read;
    int fault;
} format_reader;

/* What one directive asked for. */
typedef struct {
    int suppress;    /* '*': convert but do not assign or count */
    unsigned width;  /* 0 means no limit */
    int size;        /* 1 normally; each 'h' subtracts one, each single 'l' adds one */
    int wide_int;    /* "ll" or "I64": 64-bit integer */
    int long_double; /* 'L': 64-bit floating point, as in the DLL */
    int conversion;
} directive;

/* --- reading ------------------------------------------------------------------------- */

static int input_peek(input_reader *in) {
    if (in->consumed >= MAX_STRING) {
        in->fault = 1;
        return END_OF_INPUT;
    }
    uint8_t value;
    if (!in->io->read_byte(in->io->context, in->start + in->consumed, &value)) {
        in->fault = 1;
        return END_OF_INPUT;
    }
    return value ? value : END_OF_INPUT;
}

static void input_take(input_reader *in) {
    in->consumed++;
}

static int format_peek(format_reader *f) {
    if (f->read >= MAX_STRING) {
        f->fault = 1;
        return END_OF_INPUT;
    }
    uint8_t value;
    if (!f->io->read_byte(f->io->context, f->address, &value)) {
        f->fault = 1;
        return END_OF_INPUT;
    }
    return value ? value : END_OF_INPUT;
}

static void format_take(format_reader *f) {
    f->address++;
    f->read++;
}

/* The C locale's isspace. */
static int is_space(int c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r';
}

static void skip_input_space(input_reader *in) {
    while (is_space(input_peek(in))) input_take(in);
}

static int digit_value(int c, unsigned base) {
    int value;
    if (c >= '0' && c <= '9') value = c - '0';
    else if (c >= 'a' && c <= 'f') value = c - 'a' + 10;
    else if (c >= 'A' && c <= 'F') value = c - 'A' + 10;
    else return -1;
    return value < (int)base ? value : -1;
}

/* Width counts down; 0 means unlimited, so it is kept as "remaining + 1" internally. */
typedef struct {
    unsigned remaining;
    int unlimited;
} width_left;

static width_left width_start(unsigned width) {
    width_left w = {width, width == 0};
    return w;
}

static int width_allows(const width_left *w) {
    return w->unlimited || w->remaining > 0;
}

static void width_use(width_left *w) {
    if (!w->unlimited) w->remaining--;
}

/* --- writing --------------------------------------------------------------------------- */

typedef struct {
    const guest_scanf_io *io;
    unsigned next_argument;
    int fault;
} writer;

static void store(writer *out, const void *data, uint32_t size) {
    uint32_t target = out->io->argument(out->io->context, out->next_argument++);
    if (!out->io->write(out->io->context, target, data, size)) out->fault = 1;
}

static void store_integer(writer *out, const directive *d, uint64_t value) {
    if (d->wide_int) {
        store(out, &value, 8);
    } else if (d->size == 0) {
        /* %hd: "70000" | "%hd" -> 0x1170, the low 16 bits. */
        uint16_t narrow = (uint16_t)value;
        store(out, &narrow, 2);
    } else {
        /* Any other size, including "hh" ("9" | "%hhd" -> four bytes). */
        uint32_t word = (uint32_t)value;
        store(out, &word, 4);
    }
}

/* --- conversions ----------------------------------------------------------------------- */

typedef enum { CONVERTED, NO_MATCH, UNSUPPORTED } conversion_result;

/* %d %i %u %o %x %X %p. Integers wrap silently, as the DLL's do:
 * "4294967296" | "%d" -> 0, "-2147483649" | "%d" -> 0x7FFFFFFF. */
static conversion_result scan_integer(input_reader *in, writer *out, const directive *d) {
    width_left width = width_start(d->width);
    unsigned base = 10;
    switch (d->conversion) {
    case 'o': base = 8; break;
    case 'x': case 'X': case 'p': base = 16; break;
    case 'i': base = 0; break; /* decided by the prefix */
    default: break;
    }
    int negative = 0;
    int started = 0; /* at least one digit belongs to the number */
    int c = input_peek(in);
    if ((c == '-' || c == '+') && width_allows(&width)) {
        negative = c == '-';
        input_take(in);
        width_use(&width);
    }
    if ((base == 16 || base == 0) && width_allows(&width) && input_peek(in) == '0') {
        input_take(in);
        width_use(&width);
        started = 1;
        c = input_peek(in);
        if ((c == 'x' || c == 'X') && width_allows(&width)) {
            /* After "0x" a hex digit is required: "0x" | "%x" -> -1, "0xg" | "%x" -> 0. */
            input_take(in);
            width_use(&width);
            started = 0;
            base = 16;
        } else if (base == 0) {
            base = 8; /* "017" | "%i" -> 15 */
        }
    }
    if (base == 0) base = 10;
    uint64_t value = 0;
    while (width_allows(&width)) {
        int digit = digit_value(input_peek(in), base);
        if (digit < 0) break;
        value = d->wide_int ? value * base + (uint64_t)digit : (uint32_t)((uint32_t)value * base + (uint32_t)digit);
        input_take(in);
        width_use(&width);
        started = 1;
    }
    if (!started) return NO_MATCH;
    if (negative) value = d->wide_int ? (uint64_t)0 - value : (uint32_t)(0u - (uint32_t)value);
    if (!d->suppress) store_integer(out, d, value);
    return CONVERTED;
}

/* %e %E %f %g %G. The text is collected as the DLL collects it, then converted with strtod.
 * Measured: "1ex" | "%f%s" -> 1.0 and "x" (a bare 'e' is consumed), ".e1" | "%f" -> 0,
 * "0x10" | "%f" -> 0.0 (no hexadecimal), "inf" | "%f" -> 0 (no words). */
static conversion_result scan_float(input_reader *in, writer *out, const directive *d) {
    if (d->size < 1) return UNSUPPORTED; /* %hf was not measured */
    width_left width = width_start(d->width);
    char text[MAX_FLOAT_TEXT + 1];
    unsigned length = 0;
#define TAKE_CHAR(ch)                                         \
    do {                                                      \
        if (length == MAX_FLOAT_TEXT) return UNSUPPORTED;     \
        text[length++] = (char)(ch);                          \
        input_take(in);                                       \
        width_use(&width);                                    \
    } while (0)
    int c = input_peek(in);
    if ((c == '-' || c == '+') && width_allows(&width)) TAKE_CHAR(c);
    int digits = 0;
    while (width_allows(&width) && (c = input_peek(in)) >= '0' && c <= '9') {
        TAKE_CHAR(c);
        digits++;
    }
    if (width_allows(&width) && input_peek(in) == '.') {
        TAKE_CHAR('.');
        while (width_allows(&width) && (c = input_peek(in)) >= '0' && c <= '9') {
            TAKE_CHAR(c);
            digits++;
        }
    }
    if (!digits) return NO_MATCH;
    if (width_allows(&width) && ((c = input_peek(in)) == 'e' || c == 'E')) {
        TAKE_CHAR(c);
        if (width_allows(&width) && ((c = input_peek(in)) == '-' || c == '+')) TAKE_CHAR(c);
        while (width_allows(&width) && (c = input_peek(in)) >= '0' && c <= '9') TAKE_CHAR(c);
    }
#undef TAKE_CHAR
    text[length] = 0;
    double value = strtod(text, NULL); /* "1e" and "1e+" read as 1.0, as in the DLL */
    if (!d->suppress) {
        if (d->size > 1 || d->long_double) {
            store(out, &value, 8);
        } else {
            /* Through double, as the DLL does: "1e40" | "%f" -> +inf, "0.1" | "%f" -> 0x3DCCCCCD. */
            float narrow = (float)value;
            store(out, &narrow, 4);
        }
    }
    return CONVERTED;
}

/* %c: no whitespace skipping (" ab" | "%c" -> ' '). A short read at the end still counts:
 * "ab" | "%3c" -> 1, writing two bytes. */
static conversion_result scan_chars(input_reader *in, writer *out, const directive *d) {
    unsigned want = d->width ? d->width : 1;
    uint8_t buffer[256];
    unsigned have = 0;
    uint32_t target = 0;
    if (!d->suppress) target = out->io->argument(out->io->context, out->next_argument++);
    while (have < want) {
        int c = input_peek(in);
        if (c == END_OF_INPUT) break;
        buffer[have % sizeof buffer] = (uint8_t)c;
        input_take(in);
        have++;
        if (!d->suppress && have % sizeof buffer == 0 &&
            !out->io->write(out->io->context, target + have - sizeof buffer, buffer, sizeof buffer)) out->fault = 1;
    }
    if (!have) return NO_MATCH;
    unsigned tail = have % sizeof buffer;
    if (!d->suppress && tail && !out->io->write(out->io->context, target + have - tail, buffer, tail)) out->fault = 1;
    return CONVERTED;
}

/* A %[...] set, parsed from the format. */
typedef struct {
    uint8_t member[256];
} char_set;

static int parse_set(format_reader *f, char_set *set) {
    memset(set, 0, sizeof *set);
    int negate = 0;
    if (format_peek(f) == '^') {
        negate = 1;
        format_take(f);
    }
    int first = 1;
    int previous = -1;
    for (;;) {
        int c = format_peek(f);
        if (c == END_OF_INPUT) return 0; /* no closing ']' */
        format_take(f);
        if (c == ']' && !first) break;
        first = 0;
        if (c == '-' && previous >= 0 && format_peek(f) != ']' && format_peek(f) != END_OF_INPUT) {
            int last = format_peek(f);
            format_take(f);
            /* A reversed range is swapped: "z-a" | "%[z-a]" -> "z" (the set is a..z, not '-'). */
            int low = previous < last ? previous : last;
            int high = previous < last ? last : previous;
            for (int ch = low; ch <= high; ch++) set->member[ch] = 1;
            previous = -1;
            continue;
        }
        set->member[c] = 1; /* includes a leading ']' and a trailing '-' */
        previous = c;
    }
    if (negate)
        for (int ch = 0; ch < 256; ch++) set->member[ch] = !set->member[ch];
    return 1;
}

/* %s (after skipping whitespace) and %[...] (no skipping) both store a NUL-terminated string. */
static conversion_result scan_string(input_reader *in, writer *out, const directive *d, const char_set *set) {
    width_left width = width_start(d->width);
    uint32_t target = 0;
    if (!d->suppress) target = out->io->argument(out->io->context, out->next_argument++);
    uint32_t length = 0;
    while (width_allows(&width)) {
        int c = input_peek(in);
        if (c == END_OF_INPUT) break;
        if (set ? !set->member[c] : is_space(c)) break;
        if (!d->suppress) {
            uint8_t byte = (uint8_t)c;
            if (!out->io->write(out->io->context, target + length, &byte, 1)) out->fault = 1;
        }
        input_take(in);
        width_use(&width);
        length++;
    }
    if (!length) return NO_MATCH;
    if (!d->suppress) {
        uint8_t zero = 0;
        if (!out->io->write(out->io->context, target + length, &zero, 1)) out->fault = 1;
    }
    return CONVERTED;
}

/* --- the format loop ------------------------------------------------------------------- */

/* Reads "*", the width and the size prefix after '%'. Returns 0 for an unsupported prefix. */
static int parse_directive(format_reader *f, directive *d) {
    memset(d, 0, sizeof *d);
    d->size = 1;
    if (format_peek(f) == '*') {
        d->suppress = 1;
        format_take(f);
    }
    int c;
    while ((c = format_peek(f)) >= '0' && c <= '9') {
        if (d->width > 100000000u) return 0;
        d->width = d->width * 10 + (unsigned)(c - '0');
        format_take(f);
    }
    for (;;) {
        c = format_peek(f);
        if (c == 'h') {
            d->size--;
            format_take(f);
        } else if (c == 'l') {
            format_take(f);
            if (format_peek(f) == 'l') { /* "9" | "%lld" -> eight bytes */
                format_take(f);
                d->wide_int = 1;
            } else {
                d->size++;
            }
        } else if (c == 'L') {
            d->long_double = 1;
            format_take(f);
        } else if (c == 'I') {
            format_take(f);
            int a = format_peek(f);
            format_take(f);
            int b = format_peek(f);
            format_take(f);
            if (a == '6' && b == '4') d->wide_int = 1;
            else if (!(a == '3' && b == '2')) return 0;
        } else if (c == 'w') {
            return 0; /* wide characters */
        } else {
            break;
        }
    }
    d->conversion = format_peek(f);
    if (d->conversion == END_OF_INPUT) return 0;
    format_take(f);
    return 1;
}

guest_scanf_status guest_sscanf(const guest_scanf_io *io, uint32_t input, uint32_t format,
                                int32_t *result, unsigned *arguments_used) {
    input_reader in = {io, input, 0, 0};
    format_reader f = {io, format, 0, 0};
    writer out = {io, 0, 0};
    int32_t count = 0;
    int converted_any = 0; /* a conversion succeeded, even a suppressed one */
    int at_end = 0;        /* the failure happened because the input ended */
    for (;;) {
        int c = format_peek(&f);
        if (f.fault || in.fault || out.fault) break;
        if (c == END_OF_INPUT) goto finished;
        if (is_space(c)) {
            /* Whitespace in the format matches any amount, including none:
             * "self.value=7" | "self.value = %d" -> 1. */
            while (is_space(format_peek(&f))) format_take(&f);
            skip_input_space(&in);
            continue;
        }
        if (c != '%') {
            format_take(&f);
            int got = input_peek(&in);
            if (got != c) {
                /* "[ 3 , 4 ]" | "[%u,%u]" -> 1: a literal does not skip whitespace. */
                at_end = got == END_OF_INPUT;
                goto failed;
            }
            input_take(&in);
            continue;
        }
        format_take(&f);
        if (format_peek(&f) == '%') {
            /* "%%" matches '%' without skipping whitespace: "5 %7" | "%d%%%d" -> 1. */
            format_take(&f);
            int got = input_peek(&in);
            if (got != '%') {
                at_end = got == END_OF_INPUT;
                goto failed;
            }
            input_take(&in);
            continue;
        }
        directive d;
        if (!parse_directive(&f, &d)) return GUEST_SCANF_UNSUPPORTED;
        if (f.fault) break;
        conversion_result r;
        char_set set;
        switch (d.conversion) {
        case 'n':
            /* Not counted, and no whitespace skipped first: "  x" | "%n%s%n" -> 0, "x", 3. */
            if (!d.suppress) {
                if (d.size < 1 || d.wide_int) return GUEST_SCANF_UNSUPPORTED; /* not measured */
                uint32_t value = in.consumed;
                store(&out, &value, 4);
            }
            continue;
        case 'c':
            if (d.size != 1 || d.long_double || d.wide_int) return GUEST_SCANF_UNSUPPORTED; /* %lc is wide */
            if (input_peek(&in) == END_OF_INPUT) {
                at_end = 1;
                goto failed;
            }
            r = scan_chars(&in, &out, &d);
            break;
        case 's':
            if (d.size != 1 || d.long_double || d.wide_int) return GUEST_SCANF_UNSUPPORTED; /* %ls is wide */
            skip_input_space(&in);
            r = scan_string(&in, &out, &d, NULL);
            break;
        case '[':
            if (d.size != 1 || d.long_double || d.wide_int) return GUEST_SCANF_UNSUPPORTED;
            if (!parse_set(&f, &set)) return GUEST_SCANF_UNSUPPORTED;
            r = scan_string(&in, &out, &d, &set);
            break;
        case 'd': case 'i': case 'u': case 'o': case 'x': case 'X': case 'p':
            if (d.long_double || d.size > 2) return GUEST_SCANF_UNSUPPORTED; /* not measured */
            skip_input_space(&in);
            r = scan_integer(&in, &out, &d);
            break;
        case 'e': case 'E': case 'f': case 'g': case 'G':
            if (d.wide_int) return GUEST_SCANF_UNSUPPORTED;
            skip_input_space(&in);
            r = scan_float(&in, &out, &d);
            break;
        default:
            return GUEST_SCANF_UNSUPPORTED; /* %S, %C, and letters the DLL does not know */
        }
        if (r == UNSUPPORTED) return GUEST_SCANF_UNSUPPORTED;
        if (in.fault || out.fault) break;
        if (r == NO_MATCH) {
            at_end = input_peek(&in) == END_OF_INPUT;
            goto failed;
        }
        converted_any = 1;
        if (!d.suppress) count++;
    }
    return GUEST_SCANF_FAULT;

failed:
    if (in.fault || f.fault || out.fault) return GUEST_SCANF_FAULT;
    /* -1 only when the input ran out before any conversion succeeded:
     * "" | "%f" -> -1, "0x" | "%x" -> -1, "7" | "%*d%d" -> 0, "Linked 12" | "Linked %u,%u" -> 1. */
    *result = at_end && !converted_any ? -1 : count;
    *arguments_used = out.next_argument;
    return GUEST_SCANF_OK;

finished:
    if (in.fault || f.fault || out.fault) return GUEST_SCANF_FAULT;
    *result = count;
    *arguments_used = out.next_argument;
    return GUEST_SCANF_OK;
}
