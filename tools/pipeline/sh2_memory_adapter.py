"""Minimal, checked adaptation of the local SH2 Horizon arena.

No allocator or address translator is replaced. Writable commits retain SH2's
backing -> shadow code -> RW process alias. Read-only commits use that same
code mapping at the final guest address, avoiding MapProcessMemory's RW alias.
"""
import hashlib
from pathlib import Path
from tools.validation import validate_sh2_backend as S
def adapt(source):
    old="window = virtmemFindAslr(WINDOW, CHUNK_ALIGN);"
    new="window = startup_legacy_probe_mode() ? virtmemFindAslr(WINDOW, CHUNK_ALIGN) : virtmemFindCodeMemory(WINDOW, CHUNK_ALIGN);"
    if source.count(old)!=1:raise ValueError("SH2 reservation source changed")
    source=source.replace(old,new,1)
    old="    memset(backing, 0, n);\n    virtmemLock();"
    new="""    memset(backing, 0, n);
    startup_prepare_backing(lo, (uint32_t)n, backing);
    if (!startup_legacy_probe_mode() && startup_commit_permission(lo, (uint32_t)n) == Perm_R) {
        /* Same SH2 backing/code mapping, at its final guest address. A
           ProcessMem alias would be RW regardless of the source permissions. */
        Result rc = svcMapProcessCodeMemory(proc(), (u64)(window + lo), (u64)backing, n);
        startup_mapping_event(lo, (uint32_t)n, backing, window + lo, window + lo, 0x77, rc, Perm_R);
        if (R_SUCCEEDED(rc)) {
            rc = svcSetProcessMemoryPermission(proc(), (u64)(window + lo), n, Perm_R);
            startup_mapping_event(lo, (uint32_t)n, backing, window + lo, window + lo, 0x73, rc, Perm_R);
        }
        if (R_FAILED(rc)) rt_fatal("mapping read-only guest memory %08X+%X failed: %x", lo, (unsigned)n, rc);
        return;
    }
    virtmemLock();"""
    if source.count(old)!=1:raise ValueError("SH2 backing initialization changed")
    source=source.replace(old,new,1)
    old="""    if (R_SUCCEEDED(rc)) rc = svcSetProcessMemoryPermission(proc(), (u64)shadow, n, Perm_Rw);
    if (R_SUCCEEDED(rc)) rc = svcMapProcessMemory(window + lo, proc(), (u64)shadow, n);"""
    new="""    startup_mapping_event(lo, (uint32_t)n, backing, shadow, window + lo, 0x77, rc, Perm_Rw);
    if (R_SUCCEEDED(rc)) {
        rc = svcSetProcessMemoryPermission(proc(), (u64)shadow, n, Perm_Rw);
        startup_mapping_event(lo, (uint32_t)n, backing, shadow, window + lo, 0x73, rc, Perm_Rw);
    }
    if (R_SUCCEEDED(rc)) {
        rc = svcMapProcessMemory(window + lo, proc(), (u64)shadow, n);
        startup_mapping_event(lo, (uint32_t)n, backing, shadow, window + lo, 0x74, rc, Perm_Rw);
    }"""
    if source.count(old)!=1:raise ValueError("SH2 mapping sequence changed")
    source=source.replace(old,new,1)
    old="    if (window) virtmemAddReservation(window, WINDOW);"
    new="    if (window) startup_reservation = virtmemAddReservation(window, WINDOW);"
    if source.count(old)!=1:raise ValueError("SH2 reservation ownership changed")
    source=source.replace(old,new,1)
    source=source.replace('    if (!window) rt_fatal("cannot reserve the guest window");',
        '    if (!window || !startup_reservation) rt_fatal("cannot reserve the guest window");',1)
    marker="static Handle proc(void) { return envGetOwnProcessHandle(); }"
    source=source.replace(marker,marker+'\n#include "horizon_arena_cleanup.h"',1)
    source=source.replace('    void *backing = memalign(align, n);','    if (startup_chunk_count == 64) rt_fatal("diagnostic mapping ownership capacity");\n    void *backing = memalign(align, n);',1)
    source=source.replace('    memset(backing, 0, n);',
        '    struct startup_chunk *owned = startup_track_backing(lo, (uint32_t)n, backing);\n    memset(backing, 0, n);',1)
    source=source.replace('        startup_mapping_event(lo, (uint32_t)n, backing, window + lo, window + lo, 0x77, rc, Perm_R);',
        '        owned->code=window+lo; owned->code_mapped=R_SUCCEEDED(rc);\n        startup_mapping_event(lo, (uint32_t)n, backing, window + lo, window + lo, 0x77, rc, Perm_R);',1)
    source=source.replace('    startup_mapping_event(lo, (uint32_t)n, backing, shadow, window + lo, 0x77, rc, Perm_Rw);',
        '    owned->code=shadow; owned->code_mapped=R_SUCCEEDED(rc);\n    startup_mapping_event(lo, (uint32_t)n, backing, shadow, window + lo, 0x77, rc, Perm_Rw);',1)
    source=source.replace('        startup_mapping_event(lo, (uint32_t)n, backing, shadow, window + lo, 0x74, rc, Perm_Rw);',
        '        owned->alias_mapped=R_SUCCEEDED(rc);\n        startup_mapping_event(lo, (uint32_t)n, backing, shadow, window + lo, 0x74, rc, Perm_Rw);',1)
    return '#include "startup_platform.h"\n'+source
def prepare(destination):
    original=S.SH2/"src/runtime/host.c"
    text=original.read_text();result=adapt(text)
    (destination/"sh2_host_adapter.c").write_text(result)
    return dict(source=str(original.relative_to(S.V.ROOT)) if hasattr(S,"V")else str(original),
        source_sha256=hashlib.sha256(original.read_bytes()).hexdigest(),
        generated_sha256=hashlib.sha256(result.encode()).hexdigest(),
        changes=["code-region guest reservation","pre-map initialization","direct R code mappings","mapping observations","reverse-order owned mapping teardown"],
        writable_commit_sequence_unchanged=True)
