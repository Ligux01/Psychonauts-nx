#pragma once
#include <stdint.h>
/* Data preparation for the statically identified ARGB8 RT request. This does
   not create a resource, validate GPU caps, or return a D3D HRESULT. */
enum {PSYCH_D9_TARGET_OK=0,PSYCH_D9_TARGET_INVALID=1,PSYCH_D9_TARGET_UNSUPPORTED=2};
typedef struct {
    uint32_t width,height,levels,usage,format,pool;
    uint32_t row_pitch,level_bytes;
} PsychD9TargetLayout;
int psych_d9_target_layout(uint32_t width,uint32_t height,uint32_t levels,
    uint32_t usage,uint32_t format,uint32_t pool,uint32_t shared_handle,
    PsychD9TargetLayout *out);
