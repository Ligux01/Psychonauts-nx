/* PSYNX_TRACE_FILES=1: each game file name the first time it is opened, by fopen
 * (stdio_fixture.h) or CreateFileA (file_fixture.h). Diagnosis of which level packs a run
 * reaches; remembers up to 4,096 names by hash and changes nothing else. PSYNX_TRACE_FILES=2
 * adds the monotonic time of each line (where start-up time goes). */
#ifndef FILE_TRACE_H
#define FILE_TRACE_H
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#ifdef __SWITCH__
/* runtime/switch/switch_main.c: the game file opened last, for the progress line. Weak, for
 * Switch programs without it. */
__attribute__((weak)) void psychonauts_progress_file(const char *name);
#endif
static void file_trace(const char *name) {
#ifdef __SWITCH__
    if (psychonauts_progress_file) psychonauts_progress_file(name);
#endif
    /* Every run's log names the level packs (*.ppf) as they open, so a hardware log says where its
     * frame times were measured (release logs had no file names, 2026-12-06). A pack opened again
     * right after itself is not repeated. */
    {
        size_t n = 0;
        while (name[n]) n++;
        if (n > 4 && name[n - 4] == '.' && (name[n - 3] | 32) == 'p' && (name[n - 2] | 32) == 'p' && (name[n - 1] | 32) == 'f') {
            const char *base = name + n;
            while (base > name && base[-1] != '\\' && base[-1] != '/') base--;
            static char last[64];
            size_t i = 0;
            int same = 1;
            for (; base[i] && i + 1 < sizeof last; i++) if ((last[i] | 32) != (base[i] | 32)) same = 0;
            if (last[i]) same = 0;
            if (!same) {
                for (i = 0; base[i] && i + 1 < sizeof last; i++) last[i] = base[i];
                last[i] = 0;
                fprintf(stderr, "level pack: %s\n", last);
            }
        }
    }
    static int trace = -1;
    if (trace < 0) { const char *t = getenv("PSYNX_TRACE_FILES"); trace = t && (*t == '1' || *t == '2') ? *t - '0' : 0; }
    if (!trace) return;
    static uint32_t seen[4096]; static unsigned seen_count;
    uint32_t hash = 2166136261u;
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) hash = (hash ^ (uint32_t)(*p | 32)) * 16777619u;
    for (unsigned i = 0; i < seen_count; i++) if (seen[i] == hash) return;
    if (seen_count < 4096) seen[seen_count++] = hash;
    if (trace == 2) {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        fprintf(stderr, "file: %s (at %lld.%03ld s)\n", name, (long long)now.tv_sec, now.tv_nsec / 1000000);
    } else
        fprintf(stderr, "file: %s\n", name);
}
#endif
