/* Direct3D 9 fixed-function stages as GLSL. See d3d9_ffp.h. */
#include "d3d9_ffp.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

/* Direct3D numbers used here. */
enum {
    RS_SPECULARENABLE = 29, RS_TEXTUREFACTOR = 60, RS_LIGHTING = 137, RS_AMBIENT = 139, RS_COLORVERTEX = 141,
    RS_DIFFUSEMATERIALSOURCE = 145, RS_AMBIENTMATERIALSOURCE = 147, RS_EMISSIVEMATERIALSOURCE = 148,
    RS_VERTEXBLEND = 151, RS_POINTSPRITEENABLE = 156, RS_INDEXEDVERTEXBLENDENABLE = 167
};
enum {
    TSS_COLOROP = 1, TSS_COLORARG1 = 2, TSS_COLORARG2 = 3, TSS_ALPHAOP = 4, TSS_ALPHAARG1 = 5, TSS_ALPHAARG2 = 6,
    TSS_TEXCOORDINDEX = 11, TSS_TEXTURETRANSFORMFLAGS = 24, TSS_COLORARG0 = 26, TSS_ALPHAARG0 = 27, TSS_RESULTARG = 28
};
enum { USAGE_POSITION = 0, USAGE_TEXCOORD = 5, USAGE_POSITIONT = 9, USAGE_COLOR = 10 };
enum { TOP_DISABLE = 1, TOP_SELECTARG1 = 2, TOP_SELECTARG2 = 3, TOP_PREMODULATE = 17, TOP_MODULATEALPHA_ADDCOLOR = 18,
       TOP_MODULATEINVCOLOR_ADDALPHA = 21, TOP_BUMPENVMAP = 22, TOP_BUMPENVMAPLUMINANCE = 23, TOP_DOTPRODUCT3 = 24,
       TOP_MULTIPLYADD = 25, TOP_LERP = 26 };
enum { TA_TEXTURE = 2, TA_TEMP = 5, TA_SELECTMASK = 0x0f, TA_COMPLEMENT = 0x10, TA_ALPHAREPLICATE = 0x20 };

/* Which of arg1, arg2, arg0 an operation reads (bits 0, 1, 2). */
static unsigned op_arguments(unsigned op) {
    if (op == TOP_SELECTARG1) return 1u;
    if (op == TOP_SELECTARG2) return 2u;
    if (op == TOP_MULTIPLYADD || op == TOP_LERP) return 7u;
    return 3u;
}

static int op_supported(unsigned op, int alpha) {
    if (op < TOP_SELECTARG1 || op > TOP_LERP) return 0;
    /* Bump mapping and premodulate need the next stage's texture; DOTPRODUCT3's alpha result
     * is not settled here. The four "add" combinations are colour operations only. */
    if (op == TOP_PREMODULATE || op == TOP_BUMPENVMAP || op == TOP_BUMPENVMAPLUMINANCE || op == TOP_DOTPRODUCT3) return 0;
    if (alpha && op >= TOP_MODULATEALPHA_ADDCOLOR && op <= TOP_MODULATEINVCOLOR_ADDALPHA) return 0;
    return 1;
}

static int arg_supported(uint32_t arg) {
    return (arg & ~(uint32_t)(TA_SELECTMASK | TA_COMPLEMENT | TA_ALPHAREPLICATE)) == 0 && (arg & TA_SELECTMASK) <= TA_TEMP;
}

int psych_d9_ffp_key(const PsychD9Draw *d, PsychD9FfpKey *k, int pixel_only, const char **why) {
    const uint32_t *rs = d->render_state;
    memset(k, 0, sizeof *k);
    if (pixel_only) goto stages;
    /* Declaration: an untransformed position; colours and texture coordinates as present. */
    int position = 0;
    for (uint32_t e = 0; e < d->elements && e < 16u; e++) {
        const uint8_t *element = d->element[e];
        const unsigned type = element[4], usage = element[6], index = element[7];
        if (usage == USAGE_POSITIONT) return *why = "fixed function: transformed vertices not implemented", 0;
        if (usage == USAGE_POSITION && index == 0) {
            if (type != 2u && type != 3u) return *why = "fixed function: position type", 0;
            position = 1;
        } else if (usage == USAGE_COLOR && index <= 1) {
            if (index == 0) k->has_diffuse = 1;
            else k->has_specular = 1;
        } else if (usage == USAGE_TEXCOORD && index < 8) {
            k->texcoords |= (uint8_t)(1u << index);
        }
    }
    if (!position) return *why = "fixed function: no position", 0;
    if (rs[RS_VERTEXBLEND] || rs[RS_INDEXEDVERTEXBLENDENABLE] || rs[RS_POINTSPRITEENABLE])
        return *why = "fixed function: vertex blending or point sprites not implemented", 0;
    k->lighting = rs[RS_LIGHTING] != 0;
    k->colorvertex = rs[RS_COLORVERTEX] != 0;
    if (rs[RS_DIFFUSEMATERIALSOURCE] > 2u || rs[RS_AMBIENTMATERIALSOURCE] > 2u || rs[RS_EMISSIVEMATERIALSOURCE] > 2u)
        return *why = "fixed function: material source", 0;
    k->diffuse_source = (uint8_t)rs[RS_DIFFUSEMATERIALSOURCE];
    k->ambient_source = (uint8_t)rs[RS_AMBIENTMATERIALSOURCE];
    k->emissive_source = (uint8_t)rs[RS_EMISSIVEMATERIALSOURCE];
stages:
    k->specular_enable = rs[RS_SPECULARENABLE] != 0;
    /* Texture stages up to the first disabled one. */
    for (unsigned s = 0; s < 8u; s++) {
        const uint32_t *t = d->stage_state[s];
        if (t[TSS_COLOROP] == TOP_DISABLE) break;
        if (!op_supported(t[TSS_COLOROP], 0)) return *why = "fixed function: colour operation not implemented", 0;
        if (t[TSS_ALPHAOP] == TOP_DISABLE || !op_supported(t[TSS_ALPHAOP], 1))
            return *why = "fixed function: alpha operation not implemented", 0;
        const uint32_t color[3] = {t[TSS_COLORARG1], t[TSS_COLORARG2], t[TSS_COLORARG0]};
        const uint32_t alpha[3] = {t[TSS_ALPHAARG1], t[TSS_ALPHAARG2], t[TSS_ALPHAARG0]};
        for (unsigned a = 0; a < 3u; a++) {
            if ((op_arguments(t[TSS_COLOROP]) >> a & 1u) && !arg_supported(color[a]))
                return *why = "fixed function: colour argument not implemented", 0;
            if ((op_arguments(t[TSS_ALPHAOP]) >> a & 1u) && !arg_supported(alpha[a]))
                return *why = "fixed function: alpha argument not implemented", 0;
            k->color_arg[s][a] = (uint8_t)color[a];
            k->alpha_arg[s][a] = (uint8_t)alpha[a];
        }
        /* A stage that reads the texture with none bound ends the stages, it included: the output
         * is the colour reaching it (measured on Windows, manifests/windows/
         * d3d9_ffp_unbound_reference.json). */
        int reads_texture = 0;
        for (unsigned a = 0; a < 3u; a++) {
            if (((op_arguments(t[TSS_COLOROP]) >> a & 1u) && (color[a] & TA_SELECTMASK) == TA_TEXTURE) ||
                ((op_arguments(t[TSS_ALPHAOP]) >> a & 1u) && (alpha[a] & TA_SELECTMASK) == TA_TEXTURE))
                reads_texture = 1;
        }
        if (reads_texture && !d->sampler[s].texture) {
            memset(k->color_arg[s], 0, sizeof k->color_arg[s]);
            memset(k->alpha_arg[s], 0, sizeof k->alpha_arg[s]);
            break;
        }
        if (t[TSS_RESULTARG] != 1u && t[TSS_RESULTARG] != TA_TEMP) return *why = "fixed function: result argument", 0;
        if (!pixel_only && t[TSS_TEXCOORDINDEX] > 7u) return *why = "fixed function: texture coordinate generation not implemented", 0;
        if (t[TSS_TEXTURETRANSFORMFLAGS]) return *why = "fixed function: texture transforms not implemented", 0;
        k->colorop[s] = (uint8_t)t[TSS_COLOROP];
        k->alphaop[s] = (uint8_t)t[TSS_ALPHAOP];
        k->result[s] = (uint8_t)t[TSS_RESULTARG];
        k->coordinate[s] = pixel_only ? (uint8_t)s : (uint8_t)t[TSS_TEXCOORDINDEX];
        k->stages = (uint8_t)(s + 1u);
    }
    return 1;
}

uint32_t psych_d9_ffp_samplers(const PsychD9FfpKey *k) {
    uint32_t mask = 0;
    for (unsigned s = 0; s < k->stages; s++) {
        for (unsigned a = 0; a < 3u; a++) {
            if (((op_arguments(k->colorop[s]) >> a & 1u) && (k->color_arg[s][a] & TA_SELECTMASK) == TA_TEXTURE) ||
                ((op_arguments(k->alphaop[s]) >> a & 1u) && (k->alpha_arg[s][a] & TA_SELECTMASK) == TA_TEXTURE))
                mask |= 1u << s;
        }
    }
    return mask;
}

uint32_t psych_d9_ffp_inputs(const PsychD9FfpKey *k, uint8_t usage[16], uint8_t usage_index[16]) {
    uint32_t inputs = 1u;
    memset(usage, 0, 16);
    memset(usage_index, 0, 16);
    usage[0] = USAGE_POSITION;
    if (k->has_diffuse) inputs |= 1u << 5, usage[5] = USAGE_COLOR, usage_index[5] = 0;
    if (k->has_specular) inputs |= 1u << 6, usage[6] = USAGE_COLOR, usage_index[6] = 1;
    for (unsigned n = 0; n < 8u; n++) {
        if (k->texcoords >> n & 1u) inputs |= 1u << (7u + n), usage[7u + n] = USAGE_TEXCOORD, usage_index[7u + n] = (uint8_t)n;
    }
    return inputs;
}

static void color_bits(uint32_t argb, uint32_t out[4]) {
    const float value[4] = {(float)(argb >> 16 & 0xffu) / 255.0f, (float)(argb >> 8 & 0xffu) / 255.0f,
                            (float)(argb & 0xffu) / 255.0f, (float)(argb >> 24) / 255.0f};
    memcpy(out, value, sizeof value);
}

void psych_d9_ffp_constants(const PsychD9Draw *d, uint32_t vertex[1][4], uint32_t pixel[1][4]) {
    color_bits(d->render_state[RS_AMBIENT], vertex[0]);
    color_bits(d->render_state[RS_TEXTUREFACTOR], pixel[0]);
}

/* ---- text ---- */
typedef struct {
    char *at;
    size_t left;
    int ok;
} Text;

static void put(Text *t, const char *format, ...) {
    va_list list;
    va_start(list, format);
    const int n = vsnprintf(t->at, t->left, format, list);
    va_end(list);
    if (n < 0 || (size_t)n >= t->left) {
        t->ok = 0;
        t->left = 0;
        return;
    }
    t->at += n;
    t->left -= (size_t)n;
}

/* The varyings of d3d9_shadergen.cpp's GLSL, for linking with the same conventions. */
static const char *varyings_out = "layout(location = 0) out vec4 o_d0;\nlayout(location = 1) out vec4 o_d1;\n"
                                  "layout(location = 2) out vec4 o_t[8];\nlayout(location = 10) out float o_fog;\n"
                                  "layout(location = 11) out float o_fogz;\n";
static const char *varyings_in = "layout(location = 0) in vec4 i_d0;\nlayout(location = 1) in vec4 i_d1;\n"
                                 "layout(location = 2) in vec4 i_t[8];\nlayout(location = 10) in float i_fog;\n"
                                 "layout(location = 11) in float i_fogz;\n";

int psych_d9_ffp_vertex_glsl(const PsychD9FfpKey *k, char *out, size_t size) {
    Text t = {out, size, 1};
    put(&t, "#version 430 core\n"
            "layout(std140, binding = 0) uniform vs_VSC { vec4 vs_c[1]; };\n"
            "layout(std140, binding = 1) uniform vs_VSP { vec4 halfpix; vec4 ascale[16]; ivec4 bgra; } vs_P;\n"
            "layout(location = 0) in vec4 v0;\n");
    if (k->has_diffuse) put(&t, "layout(location = 5) in vec4 v5;\n");
    if (k->has_specular) put(&t, "layout(location = 6) in vec4 v6;\n");
    for (unsigned n = 0; n < 8u; n++) {
        if (k->texcoords >> n & 1u) put(&t, "layout(location = %u) in vec4 v%u;\n", 7u + n, 7u + n);
    }
    put(&t, "%svoid main() {\n", varyings_out);
    /* World, view and projection are the identity (d3d9_ffp.h). */
    put(&t, "    vec4 opos = vec4(v0.xyz, 1.0);\n"
            "    vec4 dif = %s, spe = %s;\n",
        k->has_diffuse ? "v5" : "vec4(1.0)", k->has_specular ? "v6" : "vec4(0.0)");
    if (k->lighting) {
        /* No light and the all-zero material: emissive + ambient * D3DRS_AMBIENT. */
        static const char *source[3] = {"vec4(0.0)", "dif", "spe"};
        const char *diffuse = source[k->colorvertex ? k->diffuse_source : 0];
        const char *ambient = source[k->colorvertex ? k->ambient_source : 0];
        const char *emissive = source[k->colorvertex ? k->emissive_source : 0];
        put(&t, "    o_d0 = clamp(vec4(%s.rgb + %s.rgb * vs_c[0].rgb, %s.a), 0.0, 1.0);\n"
                "    o_d1 = vec4(0.0);\n",
            emissive, ambient, diffuse);
    } else {
        put(&t, "    o_d0 = dif;\n    o_d1 = spe;\n");
    }
    for (unsigned s = 0; s < 8u; s++) {
        const unsigned n = k->coordinate[s];
        if (s < k->stages && (k->texcoords >> n & 1u)) put(&t, "    o_t[%u] = v%u;\n", s, 7u + n);
        else put(&t, "    o_t[%u] = vec4(0.0, 0.0, 0.0, %s);\n", s, s < k->stages ? "1.0" : "0.0");
    }
    put(&t, "    gl_Position = opos;\n"
            "    gl_Position.xy += vs_P.halfpix.xy * opos.w;\n"
            "    o_fog = 1.0;\n"
            "    o_fogz = opos.z;\n"
            "}\n");
    return t.ok;
}

static void argument(char out[64], uint32_t arg, unsigned stage) {
    static const char *source[6] = {"vD0", "cur", "tx", "tf", "vD1", "tmp"};
    const unsigned select = arg & TA_SELECTMASK;
    const char *value = select == 1u && stage == 0 ? "vD0" : source[select];
    char replicated[32];
    if (arg & TA_ALPHAREPLICATE) snprintf(replicated, sizeof replicated, "vec4(%s.a)", value);
    else snprintf(replicated, sizeof replicated, "%s", value);
    if (arg & TA_COMPLEMENT) snprintf(out, 64, "(vec4(1.0) - %s)", replicated);
    else snprintf(out, 64, "%s", replicated);
}

/* The result of operation `op` on a1, a2, a0 as a vec4 expression (Direct3D 9's D3DTOP_*). */
static void operation(char *out, size_t n, unsigned op, const char *a1, const char *a2, const char *a0) {
    switch (op) {
    case 2: snprintf(out, n, "%s", a1); break;
    case 3: snprintf(out, n, "%s", a2); break;
    case 4: snprintf(out, n, "%s * %s", a1, a2); break;
    case 5: snprintf(out, n, "%s * %s * 2.0", a1, a2); break;
    case 6: snprintf(out, n, "%s * %s * 4.0", a1, a2); break;
    case 7: snprintf(out, n, "%s + %s", a1, a2); break;
    case 8: snprintf(out, n, "%s + %s - 0.5", a1, a2); break;
    case 9: snprintf(out, n, "(%s + %s - 0.5) * 2.0", a1, a2); break;
    case 10: snprintf(out, n, "%s - %s", a1, a2); break;
    case 11: snprintf(out, n, "%s + %s - %s * %s", a1, a2, a1, a2); break;
    case 12: snprintf(out, n, "mix(%s, %s, vD0.a)", a2, a1); break;
    case 13: snprintf(out, n, "mix(%s, %s, tx.a)", a2, a1); break;
    case 14: snprintf(out, n, "mix(%s, %s, tf.a)", a2, a1); break;
    case 15: snprintf(out, n, "%s + %s * (1.0 - tx.a)", a1, a2); break;
    case 16: snprintf(out, n, "mix(%s, %s, cur.a)", a2, a1); break;
    case 18: snprintf(out, n, "vec4(%s.rgb + %s.a * %s.rgb, 0.0)", a1, a1, a2); break;
    case 19: snprintf(out, n, "vec4(%s.rgb * %s.rgb + %s.a, 0.0)", a1, a2, a1); break;
    case 20: snprintf(out, n, "vec4((1.0 - %s.a) * %s.rgb + %s.rgb, 0.0)", a1, a2, a1); break;
    case 21: snprintf(out, n, "vec4((vec3(1.0) - %s.rgb) * %s.rgb + %s.a, 0.0)", a1, a2, a1); break;
    case 25: snprintf(out, n, "%s + %s * %s", a0, a1, a2); break;
    default: snprintf(out, n, "mix(%s, %s, %s)", a2, a1, a0); break; /* 26, LERP */
    }
}

int psych_d9_ffp_pixel_glsl(const PsychD9FfpKey *k, char *out, size_t size) {
    Text t = {out, size, 1};
    const uint32_t samplers = psych_d9_ffp_samplers(k);
    put(&t, "#version 430 core\n"
            "layout(std140, binding = 2) uniform ps_PSC { vec4 ps_c[1]; };\n"
            "layout(std140, binding = 3) uniform ps_PSP {\n"
            "    float alpha_ref; int alpha_func; int fog_mode; int pad0;\n"
            "    vec4 fog_color;\n"
            "    float fog_start; float fog_end; float fog_density; float pad1;\n"
            "} ps_P;\n");
    for (unsigned s = 0; s < 8u; s++) {
        if (samplers >> s & 1u) put(&t, "layout(binding = %u) uniform sampler2D tx%u;\n", s, s);
    }
    put(&t, "%slayout(location = 0) out vec4 o_c0;\n"
            "bool d9_cmp(int f, float a, float b) {\n"
            "    switch (f) {\n"
            "    case 1: return false;\n    case 2: return a < b;\n    case 3: return a == b;\n"
            "    case 4: return a <= b;\n    case 5: return a > b;\n    case 6: return a != b;\n"
            "    case 7: return a >= b;\n    default: return true;\n    }\n}\n"
            "void main() {\n"
            "    vec4 vD0 = i_d0, vD1 = i_d1, cur = i_d0, tmp = vec4(0.0), tx = vec4(1.0), tf = ps_c[0];\n",
        varyings_in);
    for (unsigned s = 0; s < k->stages; s++) {
        if (samplers >> s & 1u) put(&t, "    tx = texture(tx%u, i_t[%u].xy);\n", s, s);
        else put(&t, "    tx = vec4(1.0);\n");
        char a1[64], a2[64], a0[64], c1[64], c2[64], c0[64], color[512], alpha[512];
        argument(c1, k->color_arg[s][0], s);
        argument(c2, k->color_arg[s][1], s);
        argument(c0, k->color_arg[s][2], s);
        argument(a1, k->alpha_arg[s][0], s);
        argument(a2, k->alpha_arg[s][1], s);
        argument(a0, k->alpha_arg[s][2], s);
        operation(color, sizeof color, k->colorop[s], c1, c2, c0);
        operation(alpha, sizeof alpha, k->alphaop[s], a1, a2, a0);
        put(&t, "    %s = clamp(vec4((%s).rgb, (%s).a), 0.0, 1.0);\n", k->result[s] == TA_TEMP ? "tmp" : "cur", color, alpha);
    }
    if (k->specular_enable) put(&t, "    cur.rgb = clamp(cur.rgb + vD1.rgb, 0.0, 1.0);\n");
    put(&t, "    vec4 col = cur;\n"
            "    if (ps_P.alpha_func != 8 &&\n"
            "        !d9_cmp(ps_P.alpha_func, floor(clamp(col.a, 0.0, 1.0) * 255.0 + 0.5), floor(ps_P.alpha_ref * 255.0 + 0.5)))\n"
            "        discard;\n"
            "    o_c0 = col;\n"
            "}\n");
    return t.ok;
}
