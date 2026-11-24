/* Bounded diagnostic ownership of SH2's actual Horizon mappings. Included
   after the SDK declarations, in the Horizon arena block only. */
static VirtmemReservation *startup_reservation;
static struct startup_chunk {
    uint32_t va, size;
    void *backing, *code;
    unsigned code_mapped, alias_mapped;
} startup_chunks[64];
static unsigned startup_chunk_count;
static struct startup_chunk *startup_track_backing(uint32_t va, uint32_t size, void *backing) {
    if (startup_chunk_count == 64) rt_fatal("diagnostic mapping ownership capacity");
    struct startup_chunk *c = &startup_chunks[startup_chunk_count++];
    *c = (struct startup_chunk){.va=va,.size=size,.backing=backing};
    return c;
}
/* Call only after the guest worker has exited and been joined. Reverse the
   successful map operations; never free backing that is still code-mapped. */
uint32_t startup_release_guest_arena(void) {
    while (startup_chunk_count) {
        struct startup_chunk *c = &startup_chunks[startup_chunk_count-1];
        Result rc;
        if (c->alias_mapped) {
            rc = svcUnmapProcessMemory(window+c->va, proc(), (u64)c->code, c->size);
            startup_cleanup_event(c->va,c->size,0x75,rc);
            if (R_FAILED(rc)) return rc;
            c->alias_mapped = 0;
        }
        if (c->code_mapped) {
            rc = svcUnmapProcessCodeMemory(proc(), (u64)c->code, (u64)c->backing, c->size);
            startup_cleanup_event(c->va,c->size,0x78,rc);
            if (R_FAILED(rc)) return rc;
            c->code_mapped = 0;
        }
        free(c->backing); c->backing=NULL; --startup_chunk_count;
    }
    if (startup_reservation) {
        virtmemLock(); virtmemRemoveReservation(startup_reservation); virtmemUnlock();
        startup_reservation=NULL;
    }
    window=NULL;
    startup_cleanup_event(0,0,0,0);
    return 0;
}
