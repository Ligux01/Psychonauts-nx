#pragma once
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct ShaderInfo {
    uint32_t pixel, constants, relative, samplers;
    float defs[256*4];
    uint32_t defined[256];
    int32_t idefs[16*4];uint32_t idefined[16];
    uint32_t bdefs[16], bdefined[16];
    uint32_t loop_int_mask, loop_register_mask;
} ShaderInfo;
int psynx_shader_translate_v2(const unsigned char*,size_t,char*,size_t,ShaderInfo*,size_t,char*,size_t)
#ifdef __cplusplus
noexcept
#endif
;
/* As v2, for a ps_1_1 shader whose stages in cube_mask have a cube texture bound. */
int psynx_shader_translate_v3(const unsigned char*,size_t,uint32_t cube_mask,char*,size_t,ShaderInfo*,size_t,char*,size_t)
#ifdef __cplusplus
noexcept
#endif
;
#ifdef __cplusplus
}
#endif
