/* MSVCR90's _time64, _localtime64 and strftime for the game (cdecl).
 *
 * The game's Lua `date` (os_date in its Lua 5.0, 0x006B6240) calls the three: the camp store's sale
 * script asks for date("%m/%d") after every purchase (a Christmas achievement, CALI.ppf), and the
 * run stopped there (player's 0.5.4 log, 2026-12-04: reason 8 at the _time64 token).
 *
 * The time: in real-clock runs (PSYNX_REAL_CLOCK=1: the console and interactive play) the host's
 * wall clock; otherwise, so that runs repeat, a fixed date (2026-01-01 00:00 UTC, or
 * PSYNX_TIME_FIXED seconds since 1970 on the desktop) plus the virtual clock at its latest sample,
 * as GetSystemTimeAsFileTime is answered for the sound DLLs. Local time is the host's (UTC on the
 * console, whose C library has no time zone; UTC in repeatable runs).
 *
 * strftime implements the "C" locale's conversions as MSVCR90 does (%c is "%m/%d/%y %H:%M:%S",
 * %x "%m/%d/%y", %X "%H:%M:%S", the '#' flag drops leading zeros and gives the long date for
 * %#c and %#x). The time zone (%z, %Z), whose text depends on Windows' settings, and any other
 * conversion stop the run with the format. */
#ifndef CRT_TIME_FIXTURE_H
#define CRT_TIME_FIXTURE_H
#include <time.h>

#define CRT_TIME_FIXED 1767225600ll        /* 2026-01-01 00:00:00 UTC */
#define CRT_TIME_MAX 32535215999ll         /* _MAX__TIME64_T: 3000-12-31 23:59:59 */

static int64_t crt_time_now(uint32_t token) {
    static int real_clock = -1;
    if (real_clock < 0) { const char *r = getenv("PSYNX_REAL_CLOCK"); real_clock = r && *r == '1'; }
    if (real_clock) {
        const time_t now = time(NULL);
        if (now == (time_t)-1 || (int64_t)now < 0 || (int64_t)now > CRT_TIME_MAX) lock_stop_at(8, token);
        return (int64_t)now;
    }
    int64_t fixed = CRT_TIME_FIXED;
#ifndef __SWITCH__
    const char *text = getenv("PSYNX_TIME_FIXED");
    if (text && *text) {
        char *end;
        const long long value = strtoll(text, &end, 10);
        if (*end || value < 0 || value > CRT_TIME_MAX) lock_stop_at(8, token);
        fixed = value;
    }
#endif
    if (!timing_valid()) lock_stop_at(8, token);
    int ok = 1;
    const uint64_t t = timing_sample(timing_index ? timing_index - 1u : 0u, &ok);
    if (!ok) lock_stop_at(8, token);
    const int64_t when = fixed + (int64_t)(t / 1000000000u);
    if (when > CRT_TIME_MAX) lock_stop_at(8, token);
    return when;
}

/* __time64_t _time64(__time64_t *timer): EDX:EAX, and *timer when it is not NULL. */
static uint32_t crt_time64(uint32_t sp, uint32_t token) {
    if (!process_access(sp + 4, 4, 1)) lock_stop_at(8, token);
    const uint32_t timer = MEM32(sp + 4);
    if (timer && !process_access(timer, 8, 3)) lock_stop_at(8, token);
    const int64_t now = crt_time_now(token);
    if (timer) { MEM32(timer) = (uint32_t)(uint64_t)now; MEM32(timer + 4) = (uint32_t)((uint64_t)now >> 32); }
    g_edx = (uint32_t)((uint64_t)now >> 32);
    return (uint32_t)(uint64_t)now;
}

/* struct tm *_localtime64(const __time64_t *timer): a static struct tm (nine ints) the C library
 * owns, NULL for a time before 1970 or after 3000 (EINVAL). One buffer for the game (MSVCR90 keeps
 * one per thread; the game's threads run one at a time). */
static uint32_t crt_tm_buffer;
static uint32_t crt_localtime64(uint32_t sp, uint32_t token) {
    if (!process_access(sp + 4, 4, 1)) lock_stop_at(8, token);
    const uint32_t timer = MEM32(sp + 4);
    if (!timer || !process_access(timer, 8, 1)) lock_stop_at(8, token); /* NULL: the invalid parameter handler */
    const int64_t when = (int64_t)((uint64_t)MEM32(timer) | (uint64_t)MEM32(timer + 4) << 32);
    if (when < 0 || when > CRT_TIME_MAX) return 0;
    const time_t host = (time_t)when;
    struct tm parts;
    if ((int64_t)host != when || !localtime_r(&host, &parts)) lock_stop_at(8, token);
    if (!crt_tm_buffer) { crt_tm_buffer = galloc(36); if (!crt_tm_buffer) exit(91); }
    const int32_t words[9] = {parts.tm_sec, parts.tm_min, parts.tm_hour, parts.tm_mday, parts.tm_mon,
                              parts.tm_year, parts.tm_wday, parts.tm_yday, parts.tm_isdst > 0};
    for (unsigned i = 0; i < 9; i++) MEM32(crt_tm_buffer + 4u * i) = (uint32_t)words[i];
    return crt_tm_buffer;
}

/* size_t strftime(char *dest, size_t max, const char *format, const struct tm *tm) */
static const char *const crt_days[7] = {"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"};
static const char *const crt_months[12] = {"January", "February", "March", "April", "May", "June", "July",
                                           "August", "September", "October", "November", "December"};
static int crt_put(char *out, size_t size, size_t *n, const char *text) {
    for (; *text; text++) { if (*n + 1 >= size) return 0; out[(*n)++] = *text; }
    return 1;
}
static int crt_put_number(char *out, size_t size, size_t *n, int value, int digits, int strip) {
    char text[16];
    snprintf(text, sizeof text, strip ? "%d" : "%0*d", strip ? value : digits, value);
    return crt_put(out, size, n, text);
}
/* Week of the year with weeks starting on `first` (0 Sunday, 1 Monday), as the C library counts. */
static int crt_week(const int32_t tm[9], int first) {
    const int wday = (tm[6] - first + 7) % 7;
    return (tm[7] + 7 - wday) / 7;
}
static int crt_format(char *out, size_t size, size_t *n, const char *format, const int32_t tm[9], uint32_t token) {
    for (const char *p = format; *p; p++) {
        if (*p != '%') { char one[2] = {*p, 0}; if (!crt_put(out, size, n, one)) return 0; continue; }
        p++;
        int alt = 0;
        if (*p == '#') { alt = 1; p++; }
        int ok = 1;
        switch (*p) {
        case 'a': { char t[4]; memcpy(t, crt_days[tm[6]], 3); t[3] = 0; ok = crt_put(out, size, n, t); break; }
        case 'A': ok = crt_put(out, size, n, crt_days[tm[6]]); break;
        case 'b': { char t[4]; memcpy(t, crt_months[tm[4]], 3); t[3] = 0; ok = crt_put(out, size, n, t); break; }
        case 'B': ok = crt_put(out, size, n, crt_months[tm[4]]); break;
        case 'c': ok = crt_format(out, size, n, alt ? "%A, %B %#d, %Y %H:%M:%S" : "%m/%d/%y %H:%M:%S", tm, token); break;
        case 'd': ok = crt_put_number(out, size, n, tm[3], 2, alt); break;
        case 'H': ok = crt_put_number(out, size, n, tm[2], 2, alt); break;
        case 'I': ok = crt_put_number(out, size, n, tm[2] % 12 ? tm[2] % 12 : 12, 2, alt); break;
        case 'j': ok = crt_put_number(out, size, n, tm[7] + 1, 3, alt); break;
        case 'm': ok = crt_put_number(out, size, n, tm[4] + 1, 2, alt); break;
        case 'M': ok = crt_put_number(out, size, n, tm[1], 2, alt); break;
        case 'p': ok = crt_put(out, size, n, tm[2] < 12 ? "AM" : "PM"); break;
        case 'S': ok = crt_put_number(out, size, n, tm[0], 2, alt); break;
        case 'U': ok = crt_put_number(out, size, n, crt_week(tm, 0), 2, alt); break;
        case 'w': ok = crt_put_number(out, size, n, tm[6], 1, alt); break;
        case 'W': ok = crt_put_number(out, size, n, crt_week(tm, 1), 2, alt); break;
        case 'x': ok = crt_format(out, size, n, alt ? "%A, %B %#d, %Y" : "%m/%d/%y", tm, token); break;
        case 'X': ok = crt_format(out, size, n, "%H:%M:%S", tm, token); break;
        case 'y': ok = crt_put_number(out, size, n, (tm[5] + 1900) % 100, 2, alt); break;
        case 'Y': ok = crt_put_number(out, size, n, tm[5] + 1900, 4, alt); break;
        case '%': ok = crt_put(out, size, n, "%"); break;
        default:
            fprintf(stderr, "strftime: conversion %%%s%c in \"%s\" is not modelled\n", alt ? "#" : "", *p ? *p : '?', format);
            lock_stop_at(8, token);
        }
        if (!ok) return 0;
    }
    return 1;
}
static uint32_t crt_strftime(uint32_t sp, uint32_t token) {
    if (!process_access(sp + 4, 16, 1)) lock_stop_at(8, token);
    const uint32_t dest = MEM32(sp + 4), max = MEM32(sp + 8), format = MEM32(sp + 12), timeptr = MEM32(sp + 16);
    if (!dest || !max || !format || !timeptr || max > 65536u || !process_access(dest, max, 3) || !process_access(timeptr, 36, 1))
        lock_stop_at(8, token);
    char text[1024];
    unsigned length = 0;
    for (;; length++) {
        if (length == sizeof text || !process_access(format + length, 1, 1)) lock_stop_at(8, token);
        text[length] = (char)MEM8(format + length);
        if (!text[length]) break;
    }
    int32_t tm[9];
    for (unsigned i = 0; i < 9; i++) tm[i] = (int32_t)MEM32(timeptr + 4u * i);
    /* MSVCR90 checks the fields it formats; out of range is the invalid parameter handler. */
    if (tm[0] < 0 || tm[0] > 59 || tm[1] < 0 || tm[1] > 59 || tm[2] < 0 || tm[2] > 23 || tm[3] < 1 || tm[3] > 31 ||
        tm[4] < 0 || tm[4] > 11 || tm[5] < 0 || tm[5] > 1100 || tm[6] < 0 || tm[6] > 6 || tm[7] < 0 || tm[7] > 365)
        lock_stop_at(8, token);
    static char out[65536];
    size_t n = 0;
    const int fits = crt_format(out, max, &n, text, tm, token);
    static int trace = -1;
    if (trace < 0) { const char *t = getenv("PSYNX_TRACE_TIME"); trace = t && *t == '1'; }
    if (trace) fprintf(stderr, "strftime(\"%s\") = \"%.*s\"%s\n", text, (int)n, out, fits ? "" : " (does not fit: 0)");
    if (!fits) { MEM8(dest) = 0; return 0; }
    for (size_t i = 0; i < n; i++) MEM8(dest + (uint32_t)i) = (uint8_t)out[i];
    MEM8(dest + (uint32_t)n) = 0;
    return (uint32_t)n;
}
#endif
