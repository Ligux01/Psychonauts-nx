/* The guest's 4 GiB address window: guest address A lives at arena + A.
 *
 * Linux: one PROT_NONE reservation; commits and protection changes are mprotect, so a stray
 * access outside committed memory faults.
 *
 * Horizon (__SWITCH__): the approach of SH2-NX's host.c (references/sh2-nx/src/runtime/host.c,
 * host_arena_reserve/host_arena_commit), which runs a recompiled game on the console: reserve
 * the window with virtmemFindAslr, and commit each range by allocating zeroed backing, mapping
 * it into a code-memory shadow (svcMapProcessCodeMemory), making the shadow RW and mapping the
 * shadow into the window (svcMapProcessMemory). The window alias is always RW: Horizon refuses
 * to reprotect it (docs/SWITCH_MEMORY.md, result 0xD401), so protection changes after a commit
 * are not applied there, and pages are never unmapped. Guest code only reaches pages the
 * runtime's own checks (process_access) allow, so this changes fault behaviour only. A page is
 * committed once; a bitmap records which. Every mapping is recorded so that
 * guest_memory_release() can undo them in reverse order before the program returns: an NRO
 * returns into the homebrew loader in the same process, which needs its address space back
 * (diagnostics/switch_startup/horizon_arena_cleanup.h, confirmed on hardware in Phase 24).
 *
 * Interface: guest_memory_reserve() returns the window or NULL; guest_memory_protect(arena,
 * va, size, PROT_*) returns 0 on success, like mprotect; guest_memory_release() (Horizon only,
 * after every guest thread has stopped) returns 0 or the failing result. */
#ifndef GUEST_MEMORY_H
#define GUEST_MEMORY_H
#include <stddef.h>
#include <stdint.h>

#ifndef __SWITCH__
#include <sys/mman.h>

static uint8_t *guest_memory_reserve(void) {
    uint8_t *arena = mmap(NULL, 1ull << 32, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    return arena == MAP_FAILED ? NULL : arena;
}

static int guest_memory_protect(uint8_t *arena, uint32_t va, size_t size, int protection) {
    return mprotect(arena + va, size, protection);
}

#else
#include <malloc.h>
#include <stdlib.h>
#include <string.h>
#include <switch.h>

#ifndef PROT_NONE
#define PROT_NONE 0
#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4
#endif

#define GUEST_MEMORY_WINDOW (1ull << 32)
#define GUEST_MEMORY_CHUNK 0x200000u
static uint8_t *guest_memory_window;
static VirtmemReservation *guest_memory_reservation;
static uint8_t guest_memory_committed[(GUEST_MEMORY_WINDOW >> 12) / 8]; /* one bit per 4 KiB page */
static struct guest_memory_chunk { uint64_t offset, size; void *backing, *shadow; } *guest_memory_chunks;
static size_t guest_memory_chunk_count, guest_memory_chunk_capacity;

static uint8_t *guest_memory_reserve(void) {
    if (guest_memory_window) return NULL; /* one window per process */
    virtmemLock();
    uint8_t *window = virtmemFindAslr(GUEST_MEMORY_WINDOW, GUEST_MEMORY_CHUNK);
    if (window) guest_memory_reservation = virtmemAddReservation(window, GUEST_MEMORY_WINDOW);
    virtmemUnlock();
    if (!guest_memory_reservation) return NULL;
    guest_memory_window = window;
    return window;
}

static int guest_memory_page_committed(uint32_t page) {
    return guest_memory_committed[page >> 3] >> (page & 7) & 1;
}

/* Maps fresh zeroed memory at guest pages [first, first + count). */
static int guest_memory_map(uint32_t first, uint32_t count) {
    const uint64_t lo = (uint64_t)first << 12, n = (uint64_t)count << 12;
    const size_t align = (n >= GUEST_MEMORY_CHUNK && !(lo & (GUEST_MEMORY_CHUNK - 1))) ? GUEST_MEMORY_CHUNK : 0x1000;
    if (guest_memory_chunk_count == guest_memory_chunk_capacity) {
        const size_t capacity = guest_memory_chunk_capacity ? 2 * guest_memory_chunk_capacity : 64;
        void *grown = realloc(guest_memory_chunks, capacity * sizeof *guest_memory_chunks);
        if (!grown) return -1;
        guest_memory_chunks = grown;
        guest_memory_chunk_capacity = capacity;
    }
    void *backing = memalign(align, n);
    if (!backing) return -1;
    memset(backing, 0, n);
    const Handle process = envGetOwnProcessHandle();
    virtmemLock();
    void *shadow = virtmemFindCodeMemory(n, align);
    Result rc = shadow ? svcMapProcessCodeMemory(process, (u64)shadow, (u64)backing, n) : MAKERESULT(Module_Libnx, 1);
    virtmemUnlock();
    if (R_FAILED(rc)) {
        free(backing);
        return -1;
    }
    /* From here the backing belongs to the code mapping: recorded, and freed only by release. */
    guest_memory_chunks[guest_memory_chunk_count++] = (struct guest_memory_chunk){lo, n, backing, shadow};
    rc = svcSetProcessMemoryPermission(process, (u64)shadow, n, Perm_Rw);
    if (R_SUCCEEDED(rc)) rc = svcMapProcessMemory(guest_memory_window + lo, process, (u64)shadow, n);
    if (R_FAILED(rc)) {
        /* Not aliased: release takes the alias step only for mapped pages. */
        guest_memory_chunks[guest_memory_chunk_count - 1].offset = UINT64_MAX;
        return -1;
    }
    for (uint32_t page = first; page < first + count; page++) guest_memory_committed[page >> 3] |= (uint8_t)(1u << (page & 7));
    return 0;
}

/* Undoes every mapping, newest first, and gives the window back. Call only when no guest code
 * runs any more. Returns 0, or the first failing result (the rest stay mapped). */
static uint32_t guest_memory_release(void) {
    const Handle process = envGetOwnProcessHandle();
    while (guest_memory_chunk_count) {
        struct guest_memory_chunk *c = &guest_memory_chunks[guest_memory_chunk_count - 1];
        Result rc;
        if (c->offset != UINT64_MAX) {
            rc = svcUnmapProcessMemory(guest_memory_window + c->offset, process, (u64)c->shadow, c->size);
            if (R_FAILED(rc)) return rc;
            c->offset = UINT64_MAX;
        }
        rc = svcUnmapProcessCodeMemory(process, (u64)c->shadow, (u64)c->backing, c->size);
        if (R_FAILED(rc)) return rc;
        free(c->backing);
        guest_memory_chunk_count--;
    }
    free(guest_memory_chunks);
    guest_memory_chunks = NULL;
    guest_memory_chunk_capacity = 0;
    if (guest_memory_reservation) {
        virtmemLock();
        virtmemRemoveReservation(guest_memory_reservation);
        virtmemUnlock();
        guest_memory_reservation = NULL;
    }
    guest_memory_window = NULL;
    memset(guest_memory_committed, 0, sizeof guest_memory_committed);
    return 0;
}

static int guest_memory_protect(uint8_t *arena, uint32_t va, size_t size, int protection) {
    if (arena != guest_memory_window || !arena || (va & 0xfffu) || (uint64_t)va + size > GUEST_MEMORY_WINDOW) return -1;
    if (protection == PROT_NONE) return 0; /* see above: the mapping stays */
    const uint32_t end = (uint32_t)(((uint64_t)va + size + 0xfffu) >> 12);
    for (uint32_t page = va >> 12; page < end;) {
        if (guest_memory_page_committed(page)) {
            page++;
            continue;
        }
        uint32_t run = page;
        while (run < end && !guest_memory_page_committed(run)) run++;
        if (guest_memory_map(page, run - page)) return -1;
        page = run;
    }
    return 0;
}
#endif
#endif
