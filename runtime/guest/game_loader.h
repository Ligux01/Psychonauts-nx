/* The game program's own start-up: read the user's Psychonauts.exe, check it, map it into
 * guest memory and apply the starting state. No Python and no input stream are involved
 * at run time (roadmap M2, decision D4).
 *
 * game_state.h is generated at build time by tools/pipeline/game_state.py from the same
 * profile the replay check uses. It holds the executable's SHA-256 and section table, the
 * starting registers, and `game_patches`: every byte of the starting memory that differs
 * from the plain mapped executable and zeroed stack, thread block, runtime page and heap
 * (import slots bound to host tokens, the command line, the process's environment page).
 *
 * The game folder is PSYCHONAUTS_GAME_DIR, or ./game when that is not set.
 */
#ifndef GAME_LOADER_H
#define GAME_LOADER_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "guest_memory.h"
#include <sys/statvfs.h>

#include "game_state.h"
#include "sha256.h"

#ifdef SH2_SOUND_DLLS
static void sound_dll_map(uint8_t *arena);
#endif
static void game_fail(const char *message, const char *detail) {
    fprintf(stderr, "psychonauts: %s%s%s\n", message, detail ? ": " : "", detail ? detail : "");
    exit(73);
}

static uint32_t game_le32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/* Reads the whole executable. The caller frees it. */
static uint8_t *game_read_executable(size_t *size) {
    const char *folder = getenv("PSYCHONAUTS_GAME_DIR");
    char path[4096];
    if (snprintf(path, sizeof path, "%s/Psychonauts.exe", folder && *folder ? folder : "game") >= (int)sizeof path)
        game_fail("game folder path is too long", NULL);
    FILE *file = fopen(path, "rb");
    if (!file) game_fail("cannot open", path);
    if (fseek(file, 0, SEEK_END)) game_fail("cannot read", path);
    long length = ftell(file);
    if (length <= 0 || length > 64L << 20 || fseek(file, 0, SEEK_SET)) game_fail("unexpected file size", path);
    uint8_t *data = malloc((size_t)length);
    if (!data || fread(data, (size_t)length, 1, file) != 1) game_fail("cannot read", path);
    fclose(file);
    uint8_t hash[32];
    sha256(data, (size_t)length, hash);
    if (memcmp(hash, game_pe_sha256, 32))
        game_fail("this is not the supported Psychonauts.exe (SHA-256 differs)", path);
    *size = (size_t)length;
    return data;
}

/* Copies the headers and each section's raw bytes to their addresses; the rest stays zero.
 * The same rule as tools/contracts/guest_process.py layout(). */
static void game_map_executable(uint8_t *arena, const uint8_t *data, size_t size) {
    for (unsigned i = 0; i < GAME_SECTION_COUNT; i++) {
        const uint32_t offset = game_sections[i].raw_offset, length = game_sections[i].raw_size;
        if ((uint64_t)offset + length > size || game_sections[i].rva + (uint64_t)length > PROCESS_IMAGE_SIZE)
            game_fail("section outside the executable", NULL);
        memcpy(arena + PROCESS_IMAGE_BASE + game_sections[i].rva, data + offset, length);
    }
    if (GAME_HEADER_SIZE > size) game_fail("headers outside the executable", NULL);
    memcpy(arena + PROCESS_IMAGE_BASE, data, GAME_HEADER_SIZE);
}

static void game_apply_patches(uint8_t *arena) {
    for (unsigned i = 0; i < sizeof game_patches / sizeof *game_patches; i++) {
        const uint32_t address = game_patches[i].address, length = game_patches[i].length;
        int inside = 0;
        for (size_t r = 0; r < sizeof process_regions / sizeof *process_regions; r++)
            if (address >= process_regions[r].va &&
                (uint64_t)address + length <= (uint64_t)process_regions[r].va + process_regions[r].size) inside = 1;
        if (!inside) game_fail("starting patch outside guest memory", NULL);
        memcpy(arena + address, game_patch_bytes + game_patches[i].offset, length);
    }
}

/* The game folder's volume, read at start-up as GetDiskFreeSpaceA reports it: sectors per
 * cluster, bytes per sector, free clusters, total clusters (runtime page +0x740, the layout
 * tools/contracts/cpp_startup_contract.py uses). Free space changes from run to run. */
static void game_write_volume(uint8_t *arena) {
    const char *folder = getenv("PSYCHONAUTS_GAME_DIR");
    struct statvfs volume;
    if (statvfs(folder && *folder ? folder : "game", &volume)) game_fail("cannot read the game volume", NULL);
    uint64_t values[4] = {volume.f_frsize / 512, 512, volume.f_bavail, volume.f_blocks};
    if (volume.f_frsize < 512 || volume.f_frsize % 512) {
        /* Horizon's SD card (libnx fsdev_statvfs) reports 1-byte blocks, so its counts are bytes,
         * which overflow 32 bits on any card over 4 GiB. Report the space as 32 KiB clusters,
         * exFAT's usual cluster size for SD cards. Other block sizes keep the plain form. */
        enum { CLUSTER = 32768 };
        if (!volume.f_frsize || CLUSTER % volume.f_frsize) game_fail("unsupported volume geometry", NULL);
        values[0] = CLUSTER / 512;
        values[2] = (uint64_t)volume.f_bavail * volume.f_frsize / CLUSTER;
        values[3] = (uint64_t)volume.f_blocks * volume.f_frsize / CLUSTER;
        if (!values[3]) game_fail("unsupported volume geometry", NULL);
    }
    /* A declared input for runs that must be byte-identical (tools/replay/gate.py): free space
     * otherwise changes from run to run as the disk is used. */
    const char *free_clusters = getenv("PSYCHONAUTS_FREE_CLUSTERS");
    if (free_clusters && *free_clusters) values[2] = strtoull(free_clusters, NULL, 10);
    for (unsigned i = 0; i < 4; i++) {
        if (values[i] > 0xffffffffu) game_fail("volume exceeds 32-bit geometry", NULL);
        const uint32_t word = (uint32_t)values[i];
        memcpy(arena + PROCESS_CRT + 0x740 + 4 * i, &word, 4);
    }
}

/* Builds the guest's starting memory in an arena laid out like process_create's, then sets
 * the final page protections. */
static uint8_t *game_create_process(uint32_t services[8]) {
    uint8_t *arena = guest_memory_reserve();
    if (!arena) game_fail("cannot reserve the 4 GiB guest address space", NULL);
    for (size_t r = 0; r < sizeof process_regions / sizeof *process_regions; r++)
        if (guest_memory_protect(arena, process_regions[r].va, process_regions[r].size, PROT_READ | PROT_WRITE))
            game_fail("cannot commit guest memory", NULL);
    if (guest_memory_protect(arena, PROCESS_IMAGE_BASE, PROCESS_IMAGE_SIZE, PROT_READ | PROT_WRITE))
        game_fail("cannot commit the image", NULL);
    size_t size;
    uint8_t *data = game_read_executable(&size);
    game_map_executable(arena, data, size);
    free(data);
    game_apply_patches(arena);
#ifdef SH2_SOUND_DLLS
    sound_dll_map(arena); /* sound_dll_fixture.h */
#endif
#if defined(PROCESS_CRT) && defined(SH2_GUEST_TIMING)
    game_write_volume(arena);
#endif
    memcpy(services, game_services, 8 * sizeof *services);
    if (guest_memory_protect(arena, PROCESS_IMAGE_BASE, PROCESS_IMAGE_SIZE, PROT_NONE)) game_fail("cannot protect the image", NULL);
    for (size_t r = 0; r < sizeof process_regions / sizeof *process_regions; r++) {
        const unsigned p = process_regions[r].permissions;
        const int protection = ((p & 1) ? PROT_READ : 0) | ((p & 2) ? PROT_WRITE : 0) | ((p & 4) ? PROT_EXEC : 0);
        if (guest_memory_protect(arena, process_regions[r].va, process_regions[r].size, protection))
            game_fail("cannot protect guest memory", NULL);
    }
    return arena;
}

#endif
