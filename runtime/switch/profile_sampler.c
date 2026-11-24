/* Hardware profile of the console's game thread (2026-11-21).
 *
 * The console cannot be profiled from outside, and the desktop's caches and speed differ too much
 * to stand in for it. Translated code stores its function's name in psynx_profile_at at a fast
 * function's entry and after every call returns (PSYNX_PROFILE_HERE, runtime/switch/stack_check
 * and runtime/guest/fast_functions recomp_types.h); a host call stores "host" and its token
 * (sh2_calls_host.c, recomp_lookup_kernel). This thread, on another core, reads the marker every
 * 200 microseconds and counts. A function without a marker of its own (not a fast function, before
 * its first call) is counted as its caller.
 *
 * Reports on the SD card, next to the NRO: profile.txt gets the 60 busiest names of each minute
 * (appended), profile-all.txt the 300 busiest since the start (rewritten each minute and at the
 * end). Both are listed as the port's own files (directory_fixture.h, cpp_find_port_file). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <switch.h>

#define PROFILE_ROOT "sdmc:/switch/psychonauts-nx"
#define PROFILE_SLOTS 8192u
#define PROFILE_PERIOD_NS 200000LL
#define PROFILE_REPORT_SAMPLES 300000u /* about a minute */

extern const char *volatile psynx_profile_at; /* weak in the generated code's headers */
extern const char psynx_profile_host[];       /* sh2_calls_host.c */
extern volatile uint32_t psynx_profile_token;
uint32_t psych_d9_host_frames(void);

struct profile_row {
    const char *at;
    uint32_t token;
    uint32_t all;
    uint32_t window;
};
static struct profile_row profile_rows[PROFILE_SLOTS];
static uint32_t profile_used, profile_lost_all, profile_lost_window;
static uint64_t profile_samples_all;
static uint32_t profile_samples_window, profile_windows;
static volatile int profile_stop;
static Thread profile_thread;
static Mutex profile_lock;

static void profile_count(const char *at, uint32_t token) {
    const uint64_t key = (uint64_t)(uintptr_t)at ^ ((uint64_t)token << 32);
    uint32_t index = (uint32_t)((key * 0x9E3779B97F4A7C15ull) >> 51) % PROFILE_SLOTS;
    for (uint32_t probe = 0; probe < PROFILE_SLOTS; probe++) {
        struct profile_row *row = &profile_rows[index];
        if (row->at == at && row->token == token) {
            row->all++;
            row->window++;
            return;
        }
        if (!row->at) {
            if (profile_used * 4u >= PROFILE_SLOTS * 3u) break; /* keep the table sparse */
            row->at = at;
            row->token = token;
            row->all = 1;
            row->window = 1;
            profile_used++;
            return;
        }
        index = (index + 1u) % PROFILE_SLOTS;
    }
    profile_lost_all++;
    profile_lost_window++;
}

static int profile_by_window(const void *a, const void *b) {
    const uint32_t x = profile_rows[*(const uint32_t *)a].window, y = profile_rows[*(const uint32_t *)b].window;
    return x < y ? 1 : x > y ? -1 : 0;
}
static int profile_by_all(const void *a, const void *b) {
    const uint32_t x = profile_rows[*(const uint32_t *)a].all, y = profile_rows[*(const uint32_t *)b].all;
    return x < y ? 1 : x > y ? -1 : 0;
}

static void profile_name(const struct profile_row *row, char *out, size_t size) {
    if (row->at == psynx_profile_host) snprintf(out, size, "host %08X", (unsigned)row->token);
    else snprintf(out, size, "%s", row->at);
}

static uint32_t profile_order[PROFILE_SLOTS];
/* With profile_lock held. */
static void profile_report(int final) {
    uint32_t count = 0;
    for (uint32_t i = 0; i < PROFILE_SLOTS; i++)
        if (profile_rows[i].at) profile_order[count++] = i;
    char name[96];
    FILE *window = fopen(PROFILE_ROOT "/profile.txt", "a");
    if (window && profile_samples_window) {
        qsort(profile_order, count, sizeof *profile_order, profile_by_window);
        fprintf(window, "window %u%s: %u samples (every 200 us), frame %u, %u unrecorded\n", ++profile_windows,
                final ? " (end)" : "", profile_samples_window, psych_d9_host_frames(), profile_lost_window);
        for (uint32_t k = 0; k < count && k < 60u && profile_rows[profile_order[k]].window; k++) {
            const struct profile_row *row = &profile_rows[profile_order[k]];
            profile_name(row, name, sizeof name);
            fprintf(window, "%6.2f%% %8u %s\n", 100.0 * row->window / profile_samples_window, row->window, name);
        }
    }
    if (window) fclose(window);
    FILE *all = fopen(PROFILE_ROOT "/profile-all.txt", "w");
    if (all && profile_samples_all) {
        qsort(profile_order, count, sizeof *profile_order, profile_by_all);
        fprintf(all, "since the start: %llu samples (every 200 us), frame %u, %u names, %u unrecorded\n",
                (unsigned long long)profile_samples_all, psych_d9_host_frames(), profile_used, profile_lost_all);
        for (uint32_t k = 0; k < count && k < 300u; k++) {
            const struct profile_row *row = &profile_rows[profile_order[k]];
            profile_name(row, name, sizeof name);
            fprintf(all, "%6.2f%% %10u %s\n", 100.0 * row->all / (double)profile_samples_all, row->all, name);
        }
    }
    if (all) fclose(all);
    for (uint32_t i = 0; i < PROFILE_SLOTS; i++) profile_rows[i].window = 0;
    profile_samples_window = 0;
    profile_lost_window = 0;
}

static void profile_main(void *unused) {
    (void)unused;
    while (!profile_stop) {
        svcSleepThread(PROFILE_PERIOD_NS);
        const char *at = psynx_profile_at;
        if (!at) continue; /* before the game's code runs */
        const uint32_t token = at == psynx_profile_host ? psynx_profile_token : 0u;
        mutexLock(&profile_lock);
        profile_count(at, token);
        profile_samples_all++;
        if (++profile_samples_window >= PROFILE_REPORT_SAMPLES) profile_report(0);
        mutexUnlock(&profile_lock);
    }
}

/* Started by switch_main.c before the program thread; on core 2 (the sound output's core), at a
 * higher priority than the default 0x2C so it runs when it wakes (Horizon does not time-slice). */
void psychonauts_profile_start(void) {
    mutexInit(&profile_lock);
    remove(PROFILE_ROOT "/profile.txt");
    if (R_SUCCEEDED(threadCreate(&profile_thread, profile_main, NULL, NULL, 0x10000, 0x2A, 2)))
        threadStart(&profile_thread);
    else
        fprintf(stderr, "psychonauts: no profile thread\n");
}

/* At the end of the run: the last window and the totals. */
void psychonauts_profile_end(void) {
    profile_stop = 1;
    mutexLock(&profile_lock);
    profile_report(1);
    mutexUnlock(&profile_lock);
}
