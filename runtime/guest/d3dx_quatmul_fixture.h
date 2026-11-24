/* D3DXQuaternionMultiply(out, q1, q2) as d3dx9_40.dll computes it on the capture CPU: the SSE
 * routine at RVA 0x3E0601 (manifests/windows/d3dx_quaternion_multiply_reference.json). out = q2 q1;
 * each lane is ((w2 a + x2 b) + y2 c) + z2 d with single-precision products and sums in that
 * order, the signs coming from exact sign flips of the broadcast q2 component:
 *   x = w2 x1 + x2 w1 + y2 z1 - z2 y1      y = w2 y1 - x2 z1 + y2 w1 + z2 x1
 *   z = w2 z1 + x2 y1 - y2 x1 + z2 w1      w = w2 w1 - x2 x1 - y2 y1 - z2 z1
 * Bit-exact on 65,536 random pairs (tests/test_d3dx_quatmul.py). A result with an infinite or NaN
 * element is refused (NaN bit patterns differ between host ISAs); out is then left as it was. */
#include <fenv.h>
#include <stdint.h>
#include <string.h>
static inline float quatmul_mul(float a, float b) { volatile float r = a * b; return r; }
static inline float quatmul_add(float a, float b) { volatile float r = a + b; return r; }
static int cpp_quaternion_multiply(const uint32_t q1[4], const uint32_t q2[4], uint32_t out[4]) {
    if (fegetround() != FE_TONEAREST) return 0;
    float a[4], b[4];
    memcpy(a, q1, sizeof a);
    memcpy(b, q2, sizeof b);
    const float x1 = a[0], y1 = a[1], z1 = a[2], w1 = a[3], x2 = b[0], y2 = b[1], z2 = b[2], w2 = b[3];
    /* Per lane: first operand of each product (with its sign), second operand. */
    const float first[4][4] = {{w2, x2, y2, -z2}, {w2, -x2, y2, z2}, {w2, x2, -y2, z2}, {w2, -x2, -y2, -z2}};
    const float second[4][4] = {{x1, w1, z1, y1}, {y1, z1, w1, x1}, {z1, y1, x1, w1}, {w1, x1, y1, z1}};
    float result[4];
    for (unsigned lane = 0; lane < 4; lane++) {
        float sum = quatmul_mul(first[lane][0], second[lane][0]);
        for (unsigned term = 1; term < 4; term++) sum = quatmul_add(sum, quatmul_mul(first[lane][term], second[lane][term]));
        result[lane] = sum;
    }
    uint32_t words[4];
    memcpy(words, result, sizeof words);
    for (unsigned i = 0; i < 4; i++)
        if ((words[i] & 0x7f800000u) == 0x7f800000u) return 0;
    memcpy(out, words, sizeof words);
    return 1;
}
