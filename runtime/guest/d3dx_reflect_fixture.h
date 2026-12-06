/* D3DXMatrixReflect as measured on the SSE routine in d3dx9_40.dll.
 * The DLL normalizes all four plane coefficients with RSQRTSS and one
 * Newton step. Its squared norm accumulates (x*x + z*z) + y*y.
 * Each multiplication and addition rounds separately in single precision. */
#include <fenv.h>
#include "fp_status_hold.h"
#include <float.h>
#include "d3dx_rsqrtss.h"

static int cpp_matrix_reflect(const uint32_t words[4], uint32_t matrix[16]) {
    for (unsigned i = 0; i < 4; ++i)
        if ((words[i] & 0x7f800000u) == 0x7f800000u) return 0;
    if (fegetround() != FE_TONEAREST) return 0;
    psynx_fp_status saved;
    if (psynx_fp_hold(&saved)) return 0;
    float plane[4];
    memcpy(plane, words, sizeof plane);
    volatile float xx = plane[0] * plane[0];
    volatile float yy = plane[1] * plane[1];
    volatile float zz = plane[2] * plane[2];
    volatile float sum = xx + zz;
    volatile float squared = sum + yy;
    if (squared < FLT_MIN || squared > FLT_MAX) {
        for (unsigned i = 0; i < 16; ++i) matrix[i] = 0xffc00000u;
    } else {
        const float estimate = cpp_rsqrtss(squared);
        volatile float product = squared * estimate;
        product = product * estimate;
        volatile float correction = 3.0f - product;
        volatile float scale = estimate * 0.5f;
        scale = scale * correction;
        for (unsigned i = 0; i < 4; ++i) plane[i] *= scale;
        const float columns[4] = {-2.0f * plane[0], -2.0f * plane[1], -2.0f * plane[2], 0.0f};
        for (unsigned row = 0; row < 4; ++row) {
            for (unsigned col = 0; col < 4; ++col) {
                volatile float outer = plane[row] * columns[col];
                const float value = outer + (row == col ? 1.0f : 0.0f);
                memcpy(&matrix[row * 4u + col], &value, sizeof value);
            }
        }
    }
    return psynx_fp_restore(&saved) == 0;
}
