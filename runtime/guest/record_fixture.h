/* Record mode for replay-based checking (roadmap D1).
 *
 * When PSYCHONAUTS_RECORD_DIR is set, the native run writes one record each time
 * control crosses between original game code ("guest") and project code ("host"):
 *
 *   IN   guest -> host: an imported function was called, a callback returned,
 *        a hooked instruction ran, or a guard stopped the run.
 *   OUT  host -> guest: the host returned, called a guest callback, or stopped.
 *        Carries the register state and every guest byte the host changed.
 *
 * The x86 reference replays the guest code between records and applies each OUT
 * record instead of modelling the host function. Without the environment
 * variable every function here returns immediately and nothing is written.
 *
 * Guest writes made by host code are found with a second mapping of guest
 * memory. Generated code keeps using the normal view. While host code runs,
 * process_arena and g_xbox_mem_offset point at the second view, which is
 * read-only; the first write to a page faults, the page is saved and opened,
 * and it is closed again when host code hands control back. Only pages that
 * are actually written cost anything.
 *
 * Guest writes made by game code are tracked the same way on the normal view:
 * every page the game writes between two crossings is listed in the next IN
 * record with a CRC-32 of its contents, and the replay compares each one. So
 * every byte the game code writes is checked at the next crossing, not only at
 * snapshots. Linux test host only.
 *
 * PSYCHONAUTS_RECORD_FROM=R (roadmap D11, windowed checks): nothing is written until R
 * records (two per crossing) have passed; at the first return to guest code after that,
 * snapshot 0 is taken and recording proceeds as usual. Memory tracking runs from the start
 * either way, so the run itself is the same as an unwindowed one. In the game program,
 * PSYCHONAUTS_RECORD_FROM_PRESENT=P also waits until P frames have been presented.
 *
 * PSYCHONAUTS_RECORD_LIGHT=1 turns the memory tracking off: crossings, register
 * state and snapshots are still written, but no changed bytes and no page
 * checksums. It is for builds run under an emulator, where the fault-driven
 * tracking is too slow; their recordings are compared field by field with a
 * fully tracked one from the same starting state.
 */
#ifndef RECORD_FIXTURE_H
#define RECORD_FIXTURE_H
#ifdef RECORD_STUBS_H
#error "record_fixture.h must be included before any fixture that falls back to record_stubs.h"
#endif
#if defined(SH2_STARTUP_DIAGNOSTIC) || defined(__SWITCH__)
/* Switch builds (the diagnostics, their loader preflight and the game program) never record. */
#include "record_stubs.h"
#else
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
#include "guest_memory.h"

enum { REC_IN = 1, REC_OUT = 2, REC_SNAPSHOT = 3, REC_STEP = 4 };
enum { REC_WHY_TOKEN = 0, REC_WHY_CALLBACK_RETURN = 1, REC_WHY_RDTSC = 2, REC_WHY_CPUID = 3, REC_WHY_STOP = 4 };
enum { REC_HOW_RETURN = 0, REC_HOW_CALL = 1, REC_HOW_STOP = 2, REC_HOW_RESUME = 3, REC_HOW_JUMP = 4, REC_HOW_SWITCH = 5 };

#define REC_PAGE 4096u
#define REC_PREIMAGE_PAGES 8192u /* 32 MiB of saved originals; further pages are written whole */
#define REC_DIRTY_CAPACITY 131072u

static FILE *rec_file;
static const char *rec_directory;
static int rec_light;                   /* 1: no memory tracking, see above */
static int rec_switched;                /* another guest thread took over since the last IN */
static int rec_in_host;                 /* 1 while host code runs on the tracking view */
static uint8_t *rec_guest_view;         /* the mapping generated code uses */
static uint8_t *rec_host_view;          /* same memory, read-only except pages being written */
static uint64_t rec_sequence;           /* number of records written */
static uint32_t rec_snapshot_interval;  /* OUT records between snapshots; 0 disables */
static uint32_t rec_snapshot_count;
static uint32_t rec_since_snapshot;     /* crossings since the last snapshot */
/* PSYCHONAUTS_RECORD_LIMIT: end the run after this many records (two per crossing, one each
 * way; check.py --max-crossings doubles its number) with a recorded stop
 * (reason REC_BUDGET_REASON), so that a check of a game that no longer stops by itself (its
 * main loop runs) records a bounded run. 0: no limit. */
#define REC_BUDGET_REASON 12u
static uint64_t rec_limit;
static uint64_t rec_window_from;        /* PSYCHONAUTS_RECORD_FROM: records before the window */
static int rec_muted;                   /* 1 until the window starts: records are not written */
static uint32_t rec_window_present;     /* PSYCHONAUTS_RECORD_FROM_PRESENT (game program only) */
static uint64_t rec_window_records;     /* PSYCHONAUTS_RECORD_WINDOW_RECORDS: the window's length */
#ifdef SH2_GAME_PROGRAM
uint32_t psych_d9_host_frames(void);    /* runtime/d3d9/d3d9_host.h */
#define REC_FRAMES() psych_d9_host_frames()
#else
#define REC_FRAMES() 0xffffffffu
#endif
#ifdef SH2_WHOLE_GAME
static _Noreturn void lock_stop_at(uint32_t reason, uint32_t target); /* crt_lock_fixture.h */
#endif
static uint32_t rec_step_interval = 0xffffffffu; /* interval whose instructions are reported */
static uint32_t rec_step_first, rec_step_last = 0xffffffffu; /* guest segments within it */
static FILE *rec_index;                 /* snapshots.idx: where each interval starts in events.bin */
static uint32_t rec_dirty_page[REC_DIRTY_CAPACITY];
static uint32_t rec_dirty_count;
static struct { uint32_t page, crc, fresh; } rec_guest[REC_DIRTY_CAPACITY]; /* pages game code wrote; page is first so rows sort by address */
static uint32_t rec_guest_count;
static uint32_t rec_crc_table[4][256];
static uint8_t *rec_preimage;           /* REC_PREIMAGE_PAGES pages */
static struct sigaction rec_previous_segv;

/* State captured at IN, used to report only what the host changed. */
static double rec_entry_fp[8];
static int rec_entry_fp_top;
static RecompXmm rec_entry_xmm[8];
static uint32_t rec_entry_commit_count;

/* Recorder failures can leave a partial record or a failed output stream. */
static _Noreturn void rec_fail(const char *what) {
    fprintf(stderr, "record: %s\n", what);
    _exit(99);
}

static uint64_t rec_bytes;              /* bytes written to events.bin so far */
static void rec_write(const void *data, size_t size) {
    if (rec_muted) return;
    if (fwrite(data, 1, size, rec_file) != size) rec_fail("write failed");
    rec_bytes += size;
}

static void rec_u32(uint32_t value) { rec_write(&value, 4); }

/* Host code changes guest page protection only through this helper, so both views follow. */
static int process_protect(uint32_t va, size_t size, int protection) {
    if (!rec_file || rec_light) return guest_memory_protect(process_arena, va, size, protection);
    if (mprotect(rec_guest_view + va, size, protection & ~PROT_WRITE)) return -1;
    return mprotect(rec_host_view + va, size, protection & PROT_READ);
}

static void rec_use_view(uint8_t *view) {
    if (rec_light) return;
    process_arena = view;
    g_xbox_mem_offset = (ptrdiff_t)view;
}

static int rec_writable(uint32_t va) {
    for (size_t i = 0; i < sizeof(process_regions) / sizeof(*process_regions); i++)
        if ((process_regions[i].permissions & 2u) && va >= process_regions[i].va &&
            va - process_regions[i].va < process_regions[i].size) return 1;
    /* The sound DLLs' sections (sound_dll_fixture.h), mapped by the loader before recording. */
#ifdef SH2_SOUND_DLLS
    for (unsigned i = 0; i < process_dll_region_count; i++)
        if ((process_dll_regions[i].permissions & 2u) && va >= process_dll_regions[i].va &&
            va - process_dll_regions[i].va < process_dll_regions[i].size) return 1;
#endif
    for (unsigned i = 0; i < process_commit_count; i++)
        if (va >= process_commits[i].va && va - process_commits[i].va < process_commits[i].size) return 1;
    return 0;
}

static _Noreturn void rec_write_fault(unsigned code, uintptr_t address) {
#ifdef GUEST_RUN
    guest_fault_stop(code, address);
#else
    (void)address;
    _exit((int)code);
#endif
}

static void rec_segv(int number, siginfo_t *info, void *context) {
    const uintptr_t fault = (uintptr_t)info->si_addr, base = (uintptr_t)rec_host_view;
    if (rec_in_host && fault >= base && fault - base < (1ull << 32)) {
        const uint32_t page = (uint32_t)(fault - base) & ~(REC_PAGE - 1u);
        if (rec_writable((uint32_t)(fault - base)) && rec_dirty_count < REC_DIRTY_CAPACITY) {
            if (!rec_muted && rec_dirty_count < REC_PREIMAGE_PAGES)
                memcpy(rec_preimage + (size_t)rec_dirty_count * REC_PAGE, rec_host_view + page, REC_PAGE);
            if (mprotect(rec_host_view + page, REC_PAGE, PROT_READ | PROT_WRITE))
                rec_write_fault(99, fault);
            rec_dirty_page[rec_dirty_count++] = page;
            return;
        }
    }
    {
        const uintptr_t guest_base = (uintptr_t)rec_guest_view;
        if (fault >= guest_base && fault - guest_base < (1ull << 32) && rec_writable((uint32_t)(fault - guest_base))) {
            /* Host code must write through its own view, or the write would go unrecorded. */
            if (rec_in_host) {
                static const char text[] = "record: host code wrote through the guest view\n";
                unsigned code = write(2, text, sizeof text - 1) < 0 ? 98 : 99;
                rec_write_fault(code, fault);
            }
            if (rec_guest_count < REC_DIRTY_CAPACITY) {
                const uint32_t page = (uint32_t)(fault - guest_base) & ~(REC_PAGE - 1u);
                if (mprotect(rec_guest_view + page, REC_PAGE, PROT_READ | PROT_WRITE))
                    rec_write_fault(99, fault);
                rec_guest[rec_guest_count].fresh = 1;
                rec_guest[rec_guest_count++].page = page;
                return;
            }
        }
    }
#ifdef GUEST_RUN
    if (guest_fault_env)
        guest_fault_stop(92, fault);
#endif
    /* Not ours: say what recording knew, then hand the fault to the earlier handler. */
    {
        const uintptr_t guest_base = (uintptr_t)rec_guest_view;
        char text[200];
        const int length = snprintf(text, sizeof text, "record: unhandled fault host_code=%d view=%s guest=%08x commits=%u dirty=%u\n",
                                    rec_in_host, fault >= base && fault - base < (1ull << 32) ? "host" :
                                    fault >= guest_base && fault - guest_base < (1ull << 32) ? "guest" : "outside",
                                    (unsigned)(fault >= base && fault - base < (1ull << 32) ? fault - base : fault - guest_base),
                                    process_commit_count, rec_dirty_count);
        if (length > 0 && length < (int)sizeof text && write(2, text, (size_t)length) < 0)
            rec_write_fault(98, fault);
    }
    if (rec_previous_segv.sa_flags & SA_SIGINFO) {
        if (rec_previous_segv.sa_sigaction) rec_previous_segv.sa_sigaction(number, info, context);
    } else if (rec_previous_segv.sa_handler != SIG_DFL && rec_previous_segv.sa_handler != SIG_IGN) {
        rec_previous_segv.sa_handler(number);
    }
    rec_write_fault(92, fault);
}

static void rec_state(void) {
    const uint32_t registers[8] = {g_eax, g_ecx, g_edx, g_ebx, g_esp, g_ebp, g_esi, g_edi};
    rec_write(registers, sizeof registers);
    rec_u32((uint32_t)g_df);
    rec_u32(g_fp_control_word);
    rec_u32((uint32_t)g_fp_top);
}

/* CRC-32 as zlib computes it, so the replay can use zlib.crc32. */
static void rec_crc_init(void) {
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++) c = (c >> 1) ^ ((c & 1u) ? 0xEDB88320u : 0u);
        rec_crc_table[0][i] = c;
    }
    for (uint32_t i = 0; i < 256; i++)
        for (int t = 1; t < 4; t++)
            rec_crc_table[t][i] = (rec_crc_table[t - 1][i] >> 8) ^ rec_crc_table[0][rec_crc_table[t - 1][i] & 255u];
}
static uint32_t rec_crc_page(const uint8_t *data) {
    uint32_t c = 0xFFFFFFFFu;
    for (uint32_t i = 0; i < REC_PAGE; i += 4) {
        uint32_t word;
        memcpy(&word, data + i, 4);
        c ^= word;
        c = rec_crc_table[3][c & 255u] ^ rec_crc_table[2][(c >> 8) & 255u] ^
            rec_crc_table[1][(c >> 16) & 255u] ^ rec_crc_table[0][c >> 24];
    }
    return c ^ 0xFFFFFFFFu;
}

/* Sparse dump of all guest memory: static regions and commits, zero pages skipped. */
static void rec_snapshot_range(FILE *out, uint32_t va, uint32_t size) {
    static const uint8_t zero[REC_PAGE];
    for (uint32_t offset = 0; offset < size; offset += REC_PAGE) {
        const uint32_t length = size - offset < REC_PAGE ? size - offset : REC_PAGE;
        const uint8_t *page = process_arena + va + offset;
        if (!memcmp(page, zero, length)) continue;
        const uint32_t header[2] = {va + offset, length};
        if (fwrite(header, 1, 8, out) != 8 || fwrite(page, 1, length, out) != length) rec_fail("snapshot write");
    }
}

/* A snapshot is taken only where an imported function returns to guest code. There the
 * arithmetic flags are undefined by the Windows calling convention, so a replay worker can
 * start from the snapshot without them. The record carries the rest of the starting state. */
static void rec_snapshot(uint32_t resume) {
    if (rec_muted) return;
    char path[4096];
    if (snprintf(path, sizeof path, "%s/snapshot-%06u.bin", rec_directory, rec_snapshot_count) >= (int)sizeof path)
        rec_fail("snapshot path");
    FILE *out = fopen(path, "wb");
    if (!out) rec_fail("snapshot open");
    uint32_t fixed = 0;
    for (size_t i = 0; i < sizeof(process_regions) / sizeof(*process_regions); i++)
        if (process_regions[i].permissions & 1u) fixed++;
#ifdef SH2_SOUND_DLLS
    for (unsigned i = 0; i < process_dll_region_count; i++)
        if (process_dll_regions[i].permissions & 1u) fixed++;
#endif
    const uint32_t header[2] = {fixed + process_commit_count, fixed};
    if (fwrite(header, 1, 8, out) != 8) rec_fail("snapshot write");
    for (size_t i = 0; i < sizeof(process_regions) / sizeof(*process_regions); i++) {
        if (!(process_regions[i].permissions & 1u)) continue;
        const uint32_t row[3] = {process_regions[i].va, process_regions[i].size, process_regions[i].permissions};
        if (fwrite(row, 1, 12, out) != 12) rec_fail("snapshot write");
    }
#ifdef SH2_SOUND_DLLS
    for (unsigned i = 0; i < process_dll_region_count; i++) {
        if (!(process_dll_regions[i].permissions & 1u)) continue;
        const uint32_t row[3] = {process_dll_regions[i].va, process_dll_regions[i].size, process_dll_regions[i].permissions};
        if (fwrite(row, 1, 12, out) != 12) rec_fail("snapshot write");
    }
#endif
    for (unsigned i = 0; i < process_commit_count; i++) {
        const uint32_t row[3] = {process_commits[i].va, process_commits[i].size, 3u};
        if (fwrite(row, 1, 12, out) != 12) rec_fail("snapshot write");
    }
    for (size_t i = 0; i < sizeof(process_regions) / sizeof(*process_regions); i++)
        if (process_regions[i].permissions & 1u) rec_snapshot_range(out, process_regions[i].va, process_regions[i].size);
#ifdef SH2_SOUND_DLLS
    for (unsigned i = 0; i < process_dll_region_count; i++)
        if (process_dll_regions[i].permissions & 1u) rec_snapshot_range(out, process_dll_regions[i].va, process_dll_regions[i].size);
#endif
    for (unsigned i = 0; i < process_commit_count; i++)
        rec_snapshot_range(out, process_commits[i].va, process_commits[i].size);
    const uint32_t end[2] = {0xffffffffu, 0};
    if (fwrite(end, 1, 8, out) != 8 || fclose(out)) rec_fail("snapshot close");
    rec_u32(REC_SNAPSHOT);
    rec_u32(rec_snapshot_count++);
    rec_u32(resume);
    rec_state();
    rec_u32(g_fs_base);
    rec_write(g_fp_stack, sizeof(double) * 8);
    const RecompXmm xmm[8] = {g_xmm0, g_xmm1, g_xmm2, g_xmm3, g_xmm4, g_xmm5, g_xmm6, g_xmm7};
    rec_write(xmm, sizeof xmm);
    /* The interval that starts here begins at this offset in events.bin. */
    if (fwrite(&rec_bytes, 1, 8, rec_index) != 8 || fflush(rec_index)) rec_fail("index write");
    rec_since_snapshot = 0;
}

/* Records must not depend on the order in which a compiler emitted independent stores, so
 * page lists are written in address order. */
static int rec_compare_u32(const void *a, const void *b) {
    const uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y;
}
static int rec_compare_dirty(const void *a, const void *b) {
    const uint32_t x = rec_dirty_page[*(const uint32_t *)a], y = rec_dirty_page[*(const uint32_t *)b];
    return x < y ? -1 : x > y;
}
static uint32_t rec_dirty_order[REC_DIRTY_CAPACITY]; /* indexes into rec_dirty_page, by address */
static void rec_sort_dirty_pages(void) {
    for (uint32_t i = 0; i < rec_dirty_count; i++) rec_dirty_order[i] = i;
    if (rec_dirty_count > 1) qsort(rec_dirty_order, rec_dirty_count, sizeof *rec_dirty_order, rec_compare_dirty);
}

/* Changed-byte runs of the record being written. */
static uint8_t *rec_pending;
static size_t rec_pending_size, rec_pending_capacity;
static void rec_pending_run(uint32_t address, const uint8_t *data, uint32_t length) {
    const size_t needed = rec_pending_size + 8u + length;
    if (needed > rec_pending_capacity) {
        rec_pending_capacity = needed * 2u + 65536u;
        rec_pending = realloc(rec_pending, rec_pending_capacity);
        if (!rec_pending) rec_fail("out of memory");
    }
    memcpy(rec_pending + rec_pending_size, &address, 4);
    memcpy(rec_pending + rec_pending_size + 4, &length, 4);
    memcpy(rec_pending + rec_pending_size + 8, data, length);
    rec_pending_size = needed;
}

static void rec_enter_host(uint32_t address) {
    rec_sequence++;
    rec_use_view(rec_host_view);
    rec_in_host = 1;
    /* At the start of a host service, before it does anything: the budget's stop is like any
     * other stop there. */
#ifdef SH2_WHOLE_GAME
    if (rec_limit && rec_sequence >= rec_limit) {
        rec_limit = 0;
        fprintf(stderr, "run budget of %s records reached\n", getenv("PSYCHONAUTS_RECORD_LIMIT"));
        lock_stop_at(REC_BUDGET_REASON, address);
    }
#endif
}

/* guest -> host. When pushed_return is nonzero the generated code handed over an
 * indirect CALL before pushing its return address: the record describes the state
 * the original instruction produces, with that address on the stack. */
static void rec_in_from(uint32_t why, uint32_t address, uint32_t pushed_return) {
    if (!rec_file) return;
    if (rec_in_host) {
#ifdef GUEST_RUN
        GUEST_GUARD_AT(99, address);
#else
        rec_fail("nested IN without OUT");
#endif
    }
    const uint32_t stack_pointer = pushed_return ? g_esp - 4u : g_esp;
    /* The original CALL stores its return address; do the same so memory matches from here on. */
    if (pushed_return && process_access(stack_pointer, 4, 3)) MEM32(stack_pointer) = pushed_return;
    if (rec_muted) {
        rec_enter_host(address);
        return;
    }
    rec_u32(REC_IN);
    rec_u32(why);
    rec_u32(address);
    const uint32_t registers[8] = {g_eax, g_ecx, g_edx, g_ebx, stack_pointer, g_ebp, g_esi, g_edi};
    rec_write(registers, sizeof registers);
    rec_u32((uint32_t)g_df);
    rec_u32(g_fp_control_word);
    rec_u32((uint32_t)g_fp_top);
    /* The words at the stack pointer: return address and first arguments. */
    uint32_t stack[8] = {0};
    for (unsigned i = 0; i < 8; i++)
        if (process_access(stack_pointer + 4u * i, 4, 1)) stack[i] = MEM32(stack_pointer + 4u * i);
    if (pushed_return) stack[0] = pushed_return;
    rec_write(stack, sizeof stack);
    /* Every page game code wrote since the last crossing, with a checksum. A page that is
     * written crossing after crossing (the stack) stays open, which saves a fault each time;
     * it is closed as soon as one crossing passes without its contents changing. */
    uint32_t reported = 0, kept = 0;
    static uint32_t rows[2 * REC_DIRTY_CAPACITY];
    if (rec_guest_count > 1) qsort(rec_guest, rec_guest_count, sizeof *rec_guest, rec_compare_u32);
    for (uint32_t i = 0; i < rec_guest_count; i++) {
        const uint32_t page = rec_guest[i].page;
        if (!rec_writable(page)) continue; /* decommitted since: nothing to compare, already closed */
        const uint32_t crc = rec_crc_page(rec_guest_view + page);
        if (!rec_guest[i].fresh && crc == rec_guest[i].crc) {
            if (mprotect(rec_guest_view + page, REC_PAGE, PROT_READ)) rec_fail("close guest page");
            continue;
        }
        rows[2 * reported] = page;
        rows[2 * reported + 1] = crc;
        reported++;
        rec_guest[kept].page = page;
        rec_guest[kept].crc = crc;
        rec_guest[kept].fresh = 0;
        kept++;
    }
    rec_guest_count = kept;
    rec_u32(reported);
    rec_write(rows, 8u * reported);
    /* Diagnosis of a page mismatch (a checksum says only that a page differs):
     * PSYCHONAUTS_RECORD_DUMP="INTERVAL:SEGMENT" (check.py's mismatch fields) saves the reported
     * pages' bytes at that crossing to dump-INTERVAL-SEGMENT.bin, rows of page address + 4096 bytes. */
    static int dump_parsed;
    static uint32_t dump_interval = 0xffffffffu, dump_segment;
    if (!dump_parsed) {
        dump_parsed = 1;
        const char *dump = getenv("PSYCHONAUTS_RECORD_DUMP");
        if (dump && sscanf(dump, "%u:%u", &dump_interval, &dump_segment) != 2) rec_fail("PSYCHONAUTS_RECORD_DUMP");
    }
    if (rec_snapshot_count == dump_interval + 1u && rec_since_snapshot == dump_segment) {
        char path[4096];
        if (snprintf(path, sizeof path, "%s/dump-%u-%u.bin", rec_directory, dump_interval, dump_segment) >= (int)sizeof path)
            rec_fail("path");
        FILE *out = fopen(path, "wb");
        if (!out) rec_fail("open dump");
        for (uint32_t i = 0; i < reported; i++)
            if (fwrite(&rows[2 * i], 4, 1, out) != 1 || fwrite(rec_guest_view + rows[2 * i], REC_PAGE, 1, out) != 1)
                rec_fail("write dump");
        if (fclose(out)) rec_fail("close dump");
    }
    memcpy(rec_entry_fp, g_fp_stack, sizeof rec_entry_fp);
    rec_entry_fp_top = g_fp_top;
    const RecompXmm now[8] = {g_xmm0, g_xmm1, g_xmm2, g_xmm3, g_xmm4, g_xmm5, g_xmm6, g_xmm7};
    memcpy(rec_entry_xmm, now, sizeof now);
    rec_entry_commit_count = process_commit_count;
    rec_dirty_count = 0;
    rec_enter_host(address);
}
static void rec_in(uint32_t why, uint32_t address) { rec_in_from(why, address, 0); }

static void rec_close_host_pages(void) {
    /* Close the pages again. A page the host just decommitted has no access in either view. */
    for (uint32_t i = 0; i < rec_dirty_count; i++)
        if (mprotect(rec_host_view + rec_dirty_page[i], REC_PAGE, rec_writable(rec_dirty_page[i]) ? PROT_READ : PROT_NONE))
            rec_fail("close page");
    rec_dirty_count = 0;
}

static void rec_close_guest_pages(void) {
    for (uint32_t i = 0; i < rec_guest_count; i++) {
        const uint32_t page = rec_guest[i].page;
        if (rec_writable(page) && mprotect(rec_guest_view + page, REC_PAGE, PROT_READ))
            rec_fail("close guest page");
    }
    rec_guest_count = 0;
}

/* host -> guest */
static void rec_out(uint32_t how, uint32_t target) {
    if (!rec_file) return;
    if (!rec_in_host) {
#ifdef GUEST_RUN
        GUEST_GUARD_AT(99, 0);
#else
        rec_fail("OUT without IN");
#endif
    }
    rec_in_host = 0;
    rec_use_view(rec_guest_view);
    /* After a thread switch, the thread that leaves host code is not the one that entered it:
     * the record carries its whole state, so the replay needs nothing else about it. */
    const int switching = rec_switched && how != REC_HOW_STOP;
    if (switching) how = REC_HOW_SWITCH;
    rec_switched = 0;
    if (rec_muted) {
        rec_close_host_pages();
        rec_sequence++;
        /* Keep guest pages open during the lead-in. Close them in batches to leave room
         * in the fault tracker, and close all of them before the first tracked interval. */
        const int opening = how == REC_HOW_RETURN && rec_sequence >= rec_window_from &&
                            REC_FRAMES() >= rec_window_present;
        if (opening || rec_guest_count >= REC_DIRTY_CAPACITY / 2u) rec_close_guest_pages();
        if (opening) {
            rec_muted = 0;
            if (rec_window_records) rec_limit = rec_sequence + rec_window_records;
            rec_snapshot(target);
        }
        return;
    }
    rec_u32(REC_OUT);
    rec_u32(how);
    rec_u32(target);
    rec_state();
    const RecompXmm now[8] = {g_xmm0, g_xmm1, g_xmm2, g_xmm3, g_xmm4, g_xmm5, g_xmm6, g_xmm7};
    const uint32_t fp_changed = switching || g_fp_top != rec_entry_fp_top || memcmp(rec_entry_fp, g_fp_stack, sizeof rec_entry_fp) != 0;
    const uint32_t xmm_changed = switching || memcmp(rec_entry_xmm, now, sizeof now) != 0;
    rec_u32(fp_changed);
    if (fp_changed) rec_write(g_fp_stack, sizeof(double) * 8);
    rec_u32(xmm_changed);
    if (xmm_changed) rec_write(now, sizeof now);
    /* The commit table is sent whole on every record; it is at most 64 rows. */
    rec_u32(process_commit_count);
    rec_write(process_commits, sizeof(process_commits[0]) * process_commit_count);
    /* Changed bytes. Pages with a saved original are diffed; the rest are written whole.
     * Runs are collected in memory first so the count can be written before them
     * without seeking in the output file. */
    uint32_t runs = 0;
    rec_pending_size = 0;
    rec_sort_dirty_pages();
    for (uint32_t k = 0; k < rec_dirty_count; k++) {
        const uint32_t i = rec_dirty_order[k];
        const uint32_t page = rec_dirty_page[i];
        const uint8_t *now_page = process_arena + page;
        /* A page the host wrote and then decommitted is no longer readable; the
         * commit table in this record tells the replay to drop it. */
        if (!rec_writable(page)) continue;
        if (i >= REC_PREIMAGE_PAGES) {
            rec_pending_run(page, now_page, REC_PAGE); runs++;
            continue;
        }
        const uint8_t *before = rec_preimage + (size_t)i * REC_PAGE;
        uint32_t cursor = 0;
        while (cursor < REC_PAGE) {
            while (cursor < REC_PAGE && before[cursor] == now_page[cursor]) cursor++;
            if (cursor == REC_PAGE) break;
            uint32_t end = cursor + 1, last = cursor;
            /* Merge changes separated by fewer than 16 equal bytes into one run. */
            while (end < REC_PAGE && end - last <= 16) {
                if (before[end] != now_page[end]) last = end;
                end++;
            }
            rec_pending_run(page + cursor, now_page + cursor, last - cursor + 1); runs++;
            cursor = last + 1;
        }
    }
    rec_u32(runs);
    if (rec_pending_size) rec_write(rec_pending, rec_pending_size);
    if (how == REC_HOW_SWITCH) {
        rec_u32(g_fs_base);              /* the resumed thread's thread block */
        rec_u32(MEM32(g_fs_base + 0x24)); /* and its id, for reports */
    }
    rec_close_host_pages();
    rec_sequence++;
    rec_since_snapshot++;
    if (how == REC_HOW_STOP) {
        rec_snapshot(0);
        if (fflush(rec_file)) rec_fail("flush");
    } else if (how == REC_HOW_RETURN && rec_snapshot_interval && rec_since_snapshot >= rec_snapshot_interval) {
        rec_snapshot(target);
    }
}

/* A guard ended the run. Called from host code or straight from generated code. */
static void rec_stop(uint32_t reason, uint32_t target) {
    if (!rec_file) return;
    if (!rec_in_host) rec_in(REC_WHY_STOP, target);
    rec_out(REC_HOW_STOP, reason);
}

/* Imported function: IN at the call, OUT when the host function returns. */
static recomp_func_t rec_token_function;
static uint32_t rec_token_address;
static void rec_token_trampoline(void) {
    const recomp_func_t function = rec_token_function;
    const uint32_t resume = process_access(g_esp, 4, 1) ? MEM32(g_esp) : 0;
    rec_in(REC_WHY_TOKEN, rec_token_address);
    function();
    rec_out(REC_HOW_RETURN, resume);
}
static recomp_func_t rec_token(uint32_t address, recomp_func_t function) {
    if (!rec_file || !function) return function;
    rec_token_function = function;
    rec_token_address = address;
    return rec_token_trampoline;
}

/* Guest callback made by host code: OUT before it runs, IN when it returns. */
static recomp_func_t rec_callback_function;
static uint32_t rec_callback_address;
static void rec_callback_trampoline(void) {
    const recomp_func_t function = rec_callback_function;
    const uint32_t return_address = process_access(g_esp, 4, 1) ? MEM32(g_esp) : 0;
    rec_out(REC_HOW_CALL, rec_callback_address);
    function();
    rec_in(REC_WHY_CALLBACK_RETURN, return_address);
}
static recomp_func_t rec_callback(uint32_t address, recomp_func_t function) {
    if (!rec_file || !function || !rec_in_host) return function;
    rec_callback_function = function;
    rec_callback_address = address;
    return rec_callback_trampoline;
}

/* Threads (guest_threads.h). A switch is noted when the turn passes; the next OUT, written
 * by the thread that now runs, becomes a switch record. A new thread writes one itself
 * before its start function, and a start function's return is a crossing like any other. */
static void rec_switch_pending(void) { rec_switched = 1; }
static void rec_switch_start(uint32_t start) {
    if (rec_file && rec_in_host) rec_out(REC_HOW_SWITCH, start);
}
static void rec_thread_returned(uint32_t address) { rec_in(REC_WHY_TOKEN, address); }

/* A non-local jump (longjmp): every register may change, and execution resumes at `resume`. */
static void rec_jump(uint32_t resume) {
    if (rec_file && rec_in_host) rec_out(REC_HOW_JUMP, resume);
}

/* Narrowing: the register state before one original instruction, for one chosen interval. */
static void rec_step(uint32_t address) {
    if (!rec_file || rec_in_host || rec_snapshot_count - 1u != rec_step_interval ||
        rec_since_snapshot < rec_step_first || rec_since_snapshot > rec_step_last) return;
    const uint32_t record[12] = {REC_STEP, address, g_eax, g_ecx, g_edx, g_ebx, g_esp, g_ebp, g_esi, g_edi,
                                 (uint32_t)g_df, (uint32_t)g_fp_top};
    rec_write(record, sizeof record);
}

/* An indirect CALL that generated code hands to host code in place of the instruction. */
static void rec_call_begin(uint32_t token, uint32_t return_address) { rec_in_from(REC_WHY_TOKEN, token, return_address); }
static void rec_call_end(uint32_t return_address) { rec_out(REC_HOW_RETURN, return_address); }

/* A hooked instruction (RDTSC, CPUID) answered by host code. */
static void rec_instruction_begin(uint32_t why, uint32_t address) { rec_in(why, address); }
static void rec_instruction_end(void) { rec_out(REC_HOW_RESUME, 0); }

static void rec_start(uint32_t entry) {
    rec_directory = getenv("PSYCHONAUTS_RECORD_DIR");
    if (!rec_directory || !*rec_directory) return;
    char path[4096];
    if (snprintf(path, sizeof path, "%s/snapshots.idx", rec_directory) >= (int)sizeof path) rec_fail("path");
    rec_index = fopen(path, "wb");
    if (!rec_index) rec_fail("open snapshots.idx");
    if (snprintf(path, sizeof path, "%s/events.bin", rec_directory) >= (int)sizeof path) rec_fail("path");
    rec_file = fopen(path, "wb");
    if (!rec_file) rec_fail("open events.bin");
    static char buffer[1 << 20];
    setvbuf(rec_file, buffer, _IOFBF, sizeof buffer);
    const char *steps = getenv("PSYCHONAUTS_RECORD_STEPS");
    /* "INTERVAL" or "INTERVAL:FIRST:LAST": which guest segments report every instruction.
     * A segment is numbered by the crossings completed since the interval's snapshot. */
    if (steps && *steps) {
        char *rest;
        rec_step_interval = (uint32_t)strtoul(steps, &rest, 10);
        if (*rest == ':') {
            rec_step_first = (uint32_t)strtoul(rest + 1, &rest, 10);
            if (*rest == ':') rec_step_last = (uint32_t)strtoul(rest + 1, NULL, 10);
        }
    }
    const char *limit = getenv("PSYCHONAUTS_RECORD_LIMIT");
    rec_limit = limit ? strtoull(limit, NULL, 10) : 0;
    const char *interval = getenv("PSYCHONAUTS_RECORD_SNAPSHOT_EVERY");
    rec_snapshot_interval = interval ? (uint32_t)strtoul(interval, NULL, 10) : 0;
    rec_light = getenv("PSYCHONAUTS_RECORD_LIGHT") != NULL;
    const char *from = getenv("PSYCHONAUTS_RECORD_FROM");
    rec_window_from = from ? strtoull(from, NULL, 10) : 0;
    const char *from_present = getenv("PSYCHONAUTS_RECORD_FROM_PRESENT");
    rec_window_present = from_present ? (uint32_t)strtoul(from_present, NULL, 10) : 0;
    rec_muted = rec_window_from != 0 || rec_window_present != 0;
    const char *window_records = getenv("PSYCHONAUTS_RECORD_WINDOW_RECORDS");
    rec_window_records = window_records ? strtoull(window_records, NULL, 10) : 0;
    if (rec_light) {
        rec_snapshot(entry); /* snapshot 0: the state the run starts from */
        return;
    }
    rec_preimage = mmap(NULL, (size_t)REC_PREIMAGE_PAGES * REC_PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (rec_preimage == MAP_FAILED) rec_fail("preimage pool");
    /* Move guest memory into a shared file so it can be mapped twice. */
    char backing[64];
    snprintf(backing, sizeof backing, "/dev/shm/psychonauts-record-%ld", (long)getpid());
    const int fd = open(backing, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (fd < 0 || unlink(backing) || ftruncate(fd, (off_t)1 << 32)) rec_fail("backing file");
    static const uint8_t zero[REC_PAGE];
    for (size_t i = 0; i < sizeof(process_regions) / sizeof(*process_regions); i++) {
        if (!(process_regions[i].permissions & 1u)) continue;
        for (uint32_t offset = 0; offset < process_regions[i].size; offset += REC_PAGE) {
            const uint32_t va = process_regions[i].va + offset;
            if (memcmp(process_arena + va, zero, REC_PAGE) && pwrite(fd, process_arena + va, REC_PAGE, (off_t)va) != (ssize_t)REC_PAGE)
                rec_fail("copy guest memory");
        }
    }
#ifdef SH2_SOUND_DLLS
    for (unsigned i = 0; i < process_dll_region_count; i++) {
        if (!(process_dll_regions[i].permissions & 1u)) continue;
        for (uint32_t offset = 0; offset < process_dll_regions[i].size; offset += REC_PAGE) {
            const uint32_t va = process_dll_regions[i].va + offset;
            if (memcmp(process_arena + va, zero, REC_PAGE) && pwrite(fd, process_arena + va, REC_PAGE, (off_t)va) != (ssize_t)REC_PAGE)
                rec_fail("copy guest memory");
        }
    }
#endif
    if (process_commit_count) rec_fail("recording must start before the guest commits memory");
    rec_guest_view = process_arena;
    if (mmap(rec_guest_view, (size_t)1 << 32, PROT_NONE, MAP_SHARED | MAP_FIXED | MAP_NORESERVE, fd, 0) != rec_guest_view)
        rec_fail("remap guest view");
    rec_host_view = mmap(NULL, (size_t)1 << 32, PROT_NONE, MAP_SHARED | MAP_NORESERVE, fd, 0);
    if (rec_host_view == MAP_FAILED) rec_fail("map host view");
    close(fd);
    for (size_t i = 0; i < sizeof(process_regions) / sizeof(*process_regions); i++) {
        const unsigned p = process_regions[i].permissions;
        /* Writable regions start read-only in the guest view; the first write to a page opens it. */
        const int protection = ((p & 1) ? PROT_READ : 0) | ((p & 4) ? PROT_EXEC : 0);
        if (mprotect(rec_guest_view + process_regions[i].va, process_regions[i].size, protection) ||
            mprotect(rec_host_view + process_regions[i].va, process_regions[i].size, (p & 1) ? PROT_READ : PROT_NONE))
            rec_fail("protect views");
    }
#ifdef SH2_SOUND_DLLS
    for (unsigned i = 0; i < process_dll_region_count; i++) {
        const unsigned p = process_dll_regions[i].permissions;
        const int protection = ((p & 1) ? PROT_READ : 0) | ((p & 4) ? PROT_EXEC : 0);
        if (mprotect(rec_guest_view + process_dll_regions[i].va, process_dll_regions[i].size, protection) ||
            mprotect(rec_host_view + process_dll_regions[i].va, process_dll_regions[i].size, (p & 1) ? PROT_READ : PROT_NONE))
            rec_fail("protect views");
    }
#endif
    rec_crc_init();
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_sigaction = rec_segv;
    action.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGSEGV, &action, &rec_previous_segv)) rec_fail("sigaction");
    rec_snapshot(entry); /* snapshot 0: the state the run starts from */
}
#endif
#endif
