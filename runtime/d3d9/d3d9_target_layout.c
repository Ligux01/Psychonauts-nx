#include "d3d9_target_layout.h"
int psych_d9_target_layout(uint32_t w,uint32_t h,uint32_t levels,
    uint32_t usage,uint32_t format,uint32_t pool,uint32_t shared_handle,
    PsychD9TargetLayout *out) {
    if(!out || !w || !h)return PSYCH_D9_TARGET_INVALID;
    /* Fail before SH2 res_texture's level clamping and unknown-format fatal.
       Actual context caps and allocation availability must still be checked by
       the future resource bridge, before calling the existing SH2 allocator. */
    if(levels!=1 || usage!=1 || format!=21 || pool || shared_handle)
        return PSYCH_D9_TARGET_UNSUPPORTED;
    uint64_t pitch=(uint64_t)w*4,bytes=pitch*h;
    if(pitch>UINT32_MAX || bytes>UINT32_MAX)return PSYCH_D9_TARGET_INVALID;
    PsychD9TargetLayout parsed={w,h,levels,usage,format,pool,(uint32_t)pitch,(uint32_t)bytes};
    *out=parsed;return PSYCH_D9_TARGET_OK;
}
