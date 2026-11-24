/* Direct3D 9's fixed-function pipeline for draws with no vertex and no pixel shader, as GLSL
 * stages with the interface of the translated shaders (d3d9_shader_glsl.cpp): the same uniform
 * blocks, varyings, half-pixel offset, alpha test and output. d3d9_host.c compiles them as
 * stages of their own and draws with them like any other pair.
 *
 * The subset is the one the game reaches, and the key refuses the rest:
 *   - transforms: the device's defaults (identity world, view and projection); the game has not
 *     called SetTransform, which the guest does not answer (it stops), so they cannot differ;
 *   - lighting: on or off; no light and the default (all-zero) material, for the same reason
 *     (SetLight, LightEnable and SetMaterial stop the guest), so a lit vertex is the emissive
 *     source plus the ambient source times D3DRS_AMBIENT, with the diffuse source's alpha;
 *   - texture stages: up to the first disabled one, or the first that reads D3DTA_TEXTURE with no
 *     texture bound (measured on Windows: it and the later stages are skipped); the colour and
 *     alpha operations Direct3D 9 defines except the bump-map
 *     and premodulate ones, arguments diffuse, current, texture, factor, specular and temp
 *     with their complement and alpha-replicate modifiers, results to current or temp; texture
 *     coordinates from the vertex, without generation or texture transforms; 2D textures;
 *   - specular added when D3DRS_SPECULARENABLE is set; no fog (the host refuses fog).
 * The stage operations follow SH2-NX's generator (references/sh2-nx/src/d3d8/d3d8_shader.c),
 * which draws Silent Hill 2's fixed-function scenes on OpenGL. */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include "d3d9_host.h"

typedef struct {
    /* Vertex part. */
    uint8_t lighting, colorvertex, diffuse_source, ambient_source, emissive_source;
    uint8_t has_diffuse, has_specular; /* COLOR0, COLOR1 in the declaration */
    uint8_t texcoords;                 /* bit per TEXCOORD usage index in the declaration */
    /* Pixel part: stages 0..stages-1 are enabled. */
    uint8_t stages, specular_enable;
    uint8_t colorop[8], color_arg[8][3], alphaop[8], alpha_arg[8][3], result[8], coordinate[8];
} PsychD9FfpKey;

/* Fills the key for a draw without shaders, or with pixel_only for a draw with a vertex shader and
 * no pixel shader (the vertex part is then left zero: the shader's outputs feed the stages, stage
 * s reading its texture coordinate output s). Returns 1, or 0 with *why set. */
int psych_d9_ffp_key(const PsychD9Draw *draw, PsychD9FfpKey *key, int pixel_only, const char **why);
/* Samplers the pixel stage reads: bit per texture stage that takes D3DTA_TEXTURE. */
uint32_t psych_d9_ffp_samplers(const PsychD9FfpKey *key);
/* OpenGL 4.3 GLSL of each stage. Returns 1, or 0 when `out` is too small. */
int psych_d9_ffp_vertex_glsl(const PsychD9FfpKey *key, char *out, size_t size);
int psych_d9_ffp_pixel_glsl(const PsychD9FfpKey *key, char *out, size_t size);
/* Vertex inputs of the vertex stage, as the host maps translated shaders': input register
 * (attribute location) to declaration usage and usage index. POSITION is register 0, COLOR0 5,
 * COLOR1 6, TEXCOORDn 7+n. */
uint32_t psych_d9_ffp_inputs(const PsychD9FfpKey *key, uint8_t usage[16], uint8_t usage_index[16]);
/* The uniform values the stages read: vertex c0 = D3DRS_AMBIENT; pixel c0 = D3DRS_TEXTUREFACTOR,
 * each as float bits (red, green, blue, alpha). */
void psych_d9_ffp_constants(const PsychD9Draw *draw, uint32_t vertex[1][4], uint32_t pixel[1][4]);
