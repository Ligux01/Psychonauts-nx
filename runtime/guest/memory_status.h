/* KERNEL32 GlobalMemoryStatus for the game, whose image is not large-address-aware.
 *
 * Measured on Windows (manifests/windows/global_memory_status_reference.json, a machine with
 * 32 GB): the values come from GlobalMemoryStatusEx, saturated to 32 bits; physical memory is
 * then capped at 0x7FFFFFFF; dwTotalVirtual is 0x7FFE0000; dwMemoryLoad is computed from the
 * uncapped physical values; the last error is unchanged. Not measured, and following Wine's
 * implementation: values below the caps pass unchanged, dwAvailVirtual is capped like physical
 * memory, and dwMemoryLoad truncates.
 *
 * The host's memory stands in for the Windows machine's: on Linux /proc/meminfo (MemTotal,
 * MemAvailable; the page file is RAM plus swap); on Horizon the process's own memory
 * (svcGetInfo TotalMemorySize and UsedMemorySize; no page file, so it equals RAM). PSYCHONAUTS_MEMORY_STATUS="total,available,
 * total page file,available page file" in bytes replaces it for runs that must be
 * byte-identical (tools/replay/gate.py). dwAvailVirtual is the part of the guest's 2 GB user
 * address space not taken by its own regions and reservations; Windows would also count
 * system DLLs there.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __SWITCH__
#include <switch.h>
#endif

typedef struct {
    uint64_t total_phys, avail_phys, total_page, avail_page;
} GuestHostMemory;

static uint32_t guest_memory_saturate(uint64_t value, uint32_t cap) {
    return value > cap ? cap : (uint32_t)value;
}

/* The eight MEMORYSTATUS words. */
static void guest_memory_status(const GuestHostMemory *host, uint32_t avail_virtual, uint32_t out[8]) {
    out[0] = 32u;
    out[1] = host->total_phys && host->avail_phys <= host->total_phys
                 ? (uint32_t)((host->total_phys - host->avail_phys) * 100u / host->total_phys)
                 : 0u;
    out[2] = guest_memory_saturate(host->total_phys, 0x7fffffffu);
    out[3] = guest_memory_saturate(host->avail_phys, 0x7fffffffu);
    out[4] = guest_memory_saturate(host->total_page, 0xffffffffu);
    out[5] = guest_memory_saturate(host->avail_page, 0xffffffffu);
    out[6] = 0x7ffe0000u;
    out[7] = guest_memory_saturate(avail_virtual, 0x7fffffffu);
}

/* The host's memory. Returns 0 when it cannot be read. */
static int guest_host_memory(GuestHostMemory *host) {
    const char *fixed = getenv("PSYCHONAUTS_MEMORY_STATUS");
    if (fixed && *fixed) {
        unsigned long long v[4];
        if (sscanf(fixed, "%llu,%llu,%llu,%llu", &v[0], &v[1], &v[2], &v[3]) != 4) return 0;
        *host = (GuestHostMemory){v[0], v[1], v[2], v[3]};
        return host->avail_phys <= host->total_phys && host->avail_page <= host->total_page;
    }
#ifdef __SWITCH__
    u64 process_total = 0, process_used = 0;
    if (R_FAILED(svcGetInfo(&process_total, InfoType_TotalMemorySize, CUR_PROCESS_HANDLE, 0)) ||
        R_FAILED(svcGetInfo(&process_used, InfoType_UsedMemorySize, CUR_PROCESS_HANDLE, 0)) || !process_total ||
        process_used > process_total)
        return 0;
    *host = (GuestHostMemory){process_total, process_total - process_used, process_total, process_total - process_used};
    return 1;
#else
    FILE *file = fopen("/proc/meminfo", "r");
    if (!file) return 0;
    char line[256];
    unsigned long long total = 0, available = 0, swap_total = 0, swap_free = 0, value;
    int found = 0;
    while (fgets(line, sizeof line, file)) {
        if (sscanf(line, "MemTotal: %llu kB", &value) == 1) total = value, found |= 1;
        else if (sscanf(line, "MemAvailable: %llu kB", &value) == 1) available = value, found |= 2;
        else if (sscanf(line, "SwapTotal: %llu kB", &value) == 1) swap_total = value, found |= 4;
        else if (sscanf(line, "SwapFree: %llu kB", &value) == 1) swap_free = value, found |= 8;
    }
    fclose(file);
    if (found != 15 || !total || available > total || swap_free > swap_total) return 0;
    *host = (GuestHostMemory){total * 1024u, available * 1024u, (total + swap_total) * 1024u, (available + swap_free) * 1024u};
    return 1;
#endif
}
