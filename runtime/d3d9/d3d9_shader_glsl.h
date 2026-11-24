/* Direct3D 9 shader bytecode to OpenGL 4.3 GLSL. The translator itself is the
 * shader front end in tools/graphics/shaders; this adds the OpenGL adjustments. */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include "../../tools/graphics/shaders/frontend.h"
#ifdef __cplusplus
extern "C" {
#endif
/* Writes zero-terminated GLSL into `out`. Returns 1, or 0 with the reason in `why`. */
int psych_d9_shader_glsl(const unsigned char *bytecode, size_t size, char *out, size_t out_size,
                         ShaderInfo *info, char *why, size_t why_size)
#ifdef __cplusplus
    noexcept
#endif
    ;
/* The same for a ps_1_1 shader drawn with cube textures on the stages in cube_mask. */
int psych_d9_shader_glsl_variant(const unsigned char *bytecode, size_t size, uint32_t cube_mask, char *out,
                                 size_t out_size, ShaderInfo *info, char *why, size_t why_size)
#ifdef __cplusplus
    noexcept
#endif
    ;
#ifdef __cplusplus
}
#endif
