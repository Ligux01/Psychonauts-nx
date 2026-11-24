/* Bounded import primitive using the matching SH2 instruction runtime.
 * Windows requires DWORD alignment; reject unsupported pointers before atomics.
 * The runtime CAS is a full-barrier atomic operation, not a load/store emulation. */
static uint32_t process_cas_word(uint32_t dest,uint32_t exchange,uint32_t comparand) {
    if((dest&3u) || !process_access(dest,4,3))exit(93);
    return RECOMP_ATOMIC_CAS32(XBOX_PTR(dest),comparand,exchange);
}
