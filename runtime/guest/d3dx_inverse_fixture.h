/* D3DX40 SSE D3DXMatrixInverse (d3dx9_40.dll RVA 0x3E2065) over finite inputs.
 * The operation order below is transcribed from that routine because binary32
 * results depend on it; the real-DLL digest in test_d3dx_inverse validates it.
 * The RCPSS seed comes from a table measured exhaustively on real hardware.
 * A determinant of exactly zero is the DLL's singular case: it returns NULL and writes neither the
 * matrix nor the determinant, and raises no status flag (measured on the real DLL,
 * tools/windows/capture_d3dx_inverse_singular.py, manifests/windows/d3dx_inverse_singular_windows_reference.json;
 * found in play on the Switch, 2026-11-20). Non-finite inputs and results, and determinants whose
 * reciprocal the measured RCPSS table does not cover (tiny or overflowing ones, for which the DLL
 * returns NaN or zero matrices), still fail closed; no MXCSR status shadow is claimed, and SSE state
 * observation is rejected before admission.
 */
#include <fenv.h>
#include "fp_status_hold.h"
#include "d3dx_rcpss_table.h"
static int cpp_rcpss_word(uint32_t in,uint32_t *out) {
    const uint32_t exponent=(in>>23)&255u;
    if(exponent<1u || exponent>CPP_RCPSS_MAX_EXPONENT)return 0;
    *out=(cpp_rcpss_table[(in>>12)&2047u]-((exponent-127u)<<23))|(in&0x80000000u);
    return 1;
}
static int cpp_camera_reciprocal(float dst[4],const float src[4]) {
    uint32_t in,out;memcpy(&in,src,4);
    if(!cpp_rcpss_word(in,&out))return 0;
    memcpy(dst,&out,4);return 1;
}
static float cpp_camera_reciprocal_seed(float determinant) {
    union {float f;uint32_t u;} value={.f=determinant};
    uint32_t out=0;(void)cpp_rcpss_word(value.u,&out);
    value.u=out;return value.f;
}
static inline float d3dx_mul(float a,float b){volatile float r=a*b;return r;}
static inline float d3dx_add(float a,float b){volatile float r=a+b;return r;}
static inline float d3dx_sub(float a,float b){volatile float r=a-b;return r;}
#define D3DX_LANES(name,op) static inline void d3dx_##name##ps(float a[4],const float b[4]) { \
    for(unsigned i=0;i<4;i++)a[i]=d3dx_##op(a[i],b[i]); } \
    static inline void d3dx_##name##ss(float a[4],const float b[4]){a[0]=d3dx_##op(a[0],b[0]);}
D3DX_LANES(mul,mul)
D3DX_LANES(add,add)
D3DX_LANES(sub,sub)
static inline void d3dx_shufps(float a[4],const float b[4],unsigned imm) {
    const float r[4]={a[imm&3u],a[(imm>>2)&3u],b[(imm>>4)&3u],b[(imm>>6)&3u]};
    memcpy(a,r,16);
}
static int cpp_d3dx_inverse_body(const float in[16],float out[16],float *determinant) {
    float x[8][4]={{0}},s[16][4]={{0}},det=0;
    memset(x[0],0,16); memcpy(x[2],in+2,8); memcpy(x[4],in+10,8); memcpy(x[2]+2,in+6,8);
    memcpy(x[4]+2,in+14,8); memcpy(x[3],in+8,8); memcpy(x[1],in+0,8);
    memcpy(x[3]+2,in+12,8); memcpy(x[1]+2,in+4,8); memcpy(x[5],x[2],16);
    d3dx_shufps(x[5],x[4],136); d3dx_shufps(x[4],x[2],221); memcpy(x[2],x[4],16);
    d3dx_mulps(x[2],x[5]); d3dx_shufps(x[2],x[2],177); memcpy(x[6],x[2],16);
    d3dx_shufps(x[6],x[6],78); memcpy(x[7],x[3],16); d3dx_shufps(x[3],x[1],221);
    d3dx_shufps(x[1],x[7],136); memcpy(x[7],x[3],16); d3dx_mulps(x[3],x[6]);
    d3dx_mulps(x[6],x[1]); memcpy(s[13],x[6],16); memcpy(x[6],x[7],16);
    d3dx_mulps(x[7],x[2]); d3dx_mulps(x[2],x[1]); d3dx_subps(x[3],x[7]);
    memcpy(x[7],x[6],16); d3dx_mulps(x[7],x[5]); d3dx_shufps(x[5],x[5],78);
    d3dx_shufps(x[7],x[7],177); memcpy(s[12],x[2],16); memcpy(x[2],x[4],16);
    d3dx_mulps(x[2],x[7]); d3dx_addps(x[2],x[3]); memcpy(x[3],x[7],16);
    d3dx_shufps(x[7],x[7],78); d3dx_mulps(x[3],x[1]); memcpy(s[11],x[3],16);
    memcpy(x[3],x[4],16); d3dx_mulps(x[3],x[7]); d3dx_mulps(x[7],x[1]);
    d3dx_subps(x[2],x[3]); memcpy(x[3],x[6],16); d3dx_shufps(x[3],x[3],78);
    d3dx_mulps(x[3],x[4]); d3dx_shufps(x[3],x[3],177); memcpy(s[10],x[7],16);
    memcpy(x[7],x[5],16); d3dx_mulps(x[5],x[3]); d3dx_addps(x[5],x[2]);
    memcpy(x[2],x[3],16); d3dx_shufps(x[3],x[3],78); d3dx_mulps(x[2],x[1]);
    memcpy(s[9],x[4],16); memcpy(x[4],x[7],16); d3dx_mulps(x[7],x[3]);
    d3dx_mulps(x[3],x[1]); d3dx_subps(x[5],x[7]); d3dx_subps(x[3],x[2]);
    memcpy(x[2],x[1],16); d3dx_mulps(x[1],x[5]); d3dx_shufps(x[3],x[3],78);
    memcpy(x[7],x[1],16); d3dx_shufps(x[1],x[1],78); memcpy(s[14],x[5],16);
    d3dx_addps(x[1],x[7]); memcpy(x[5],x[1],16); d3dx_shufps(x[1],x[1],177);
    d3dx_addss(x[1],x[5]); memcpy(s[15],x[1],16); memcpy(x[5],x[6],16);
    d3dx_mulps(x[5],x[2]); d3dx_shufps(x[5],x[5],177); memcpy(x[7],x[5],16);
    d3dx_shufps(x[5],x[5],78); memcpy(s[8],x[4],16); memcpy(x[4],s[9],16);
    memcpy(s[7],x[6],16); memcpy(x[6],x[4],16); d3dx_mulps(x[6],x[7]);
    d3dx_addps(x[6],x[3]); memcpy(x[3],x[4],16); d3dx_mulps(x[3],x[5]);
    d3dx_subps(x[3],x[6]); memcpy(x[6],x[4],16); d3dx_mulps(x[6],x[2]);
    d3dx_shufps(x[6],x[6],177); memcpy(s[6],x[5],16); memcpy(x[5],s[7],16);
    memcpy(s[5],x[7],16); memcpy(x[7],x[6],16); d3dx_mulps(x[7],x[5]);
    d3dx_addps(x[7],x[3]); memcpy(x[3],x[6],16); d3dx_shufps(x[3],x[3],78);
    memcpy(s[4],x[4],16); memcpy(x[4],x[5],16); d3dx_mulps(x[5],x[3]); memcpy(s[3],x[4],16);
    memcpy(x[4],x[6],16); memcpy(x[6],x[7],16); d3dx_subps(x[6],x[5]);
    memcpy(x[5],s[13],16); memcpy(x[7],s[12],16); d3dx_subps(x[5],x[7]);
    d3dx_shufps(x[5],x[5],78); memcpy(x[7],s[8],16); d3dx_mulps(x[4],x[7]);
    d3dx_mulps(x[3],x[7]); d3dx_subps(x[5],x[4]); d3dx_mulps(x[2],x[7]);
    d3dx_addps(x[3],x[5]); d3dx_shufps(x[2],x[2],177); memcpy(x[4],x[2],16);
    d3dx_shufps(x[4],x[4],78); memcpy(x[5],s[4],16); memcpy(s[2],x[6],16);
    memcpy(x[6],x[5],16); d3dx_mulps(x[5],x[2]); d3dx_mulps(x[6],x[4]);
    d3dx_addps(x[5],x[3]); memcpy(x[3],x[4],16); memcpy(x[4],x[5],16);
    d3dx_subps(x[4],x[6]); memcpy(x[5],s[10],16); memcpy(x[6],s[11],16);
    d3dx_subps(x[5],x[6]); d3dx_shufps(x[5],x[5],78); memcpy(x[6],s[5],16);
    d3dx_mulps(x[6],x[7]); d3dx_subps(x[6],x[5]); memcpy(x[5],s[6],16);
    d3dx_mulps(x[7],x[5]); d3dx_subps(x[6],x[7]); memcpy(x[5],s[3],16);
    d3dx_mulps(x[2],x[5]); d3dx_mulps(x[5],x[3]); d3dx_subps(x[6],x[2]);
    memcpy(x[2],x[5],16); d3dx_addps(x[2],x[6]); if(!(x[1][0]!=0.0f))return -1; /* singular */
    memcpy(x[6],s[2],16); memcpy(x[0],x[1],16); det=x[0][0]; memcpy(x[0],x[1],16);
    memcpy(x[1],s[14],16); memcpy(x[3],x[0],16);
    if(!cpp_camera_reciprocal(x[0],x[0]))return 0; memcpy(x[5],x[0],16);
    d3dx_mulss(x[0],x[0]); d3dx_mulss(x[3],x[0]); d3dx_addss(x[5],x[5]);
    d3dx_subss(x[5],x[3]); d3dx_shufps(x[5],x[5],0); d3dx_mulps(x[1],x[5]);
    memcpy(out+0,x[1],8); memcpy(out+2,x[1]+2,8); d3dx_mulps(x[4],x[5]);
    memcpy(out+4,x[4],8); memcpy(out+6,x[4]+2,8); d3dx_mulps(x[6],x[5]);
    memcpy(out+8,x[6],8); memcpy(out+10,x[6]+2,8); d3dx_mulps(x[5],x[2]);
    memcpy(out+12,x[5],8); memcpy(out+14,x[5]+2,8);
    *determinant=det;return 1;
}
/* 1: output and determinant hold the inverse; 2: singular (the DLL returns NULL and stores
 * nothing); 0: not admitted (the caller stops). */
static int cpp_camera_inverse(const uint32_t input[16],uint32_t output[16],
                              uint32_t *determinant,uint16_t control) {
    if(control!=0x27fu || fegetround()!=FE_TONEAREST)return 0;
    for(unsigned i=0;i<16;i++)if((input[i]&0x7f800000u)==0x7f800000u)return 0;
    psynx_fp_status saved;if(psynx_fp_hold(&saved))return 0;
    float in[16],out[16],det=0;memcpy(in,input,64);
    const int ok=cpp_d3dx_inverse_body(in,out,&det);
    if(psynx_fp_restore(&saved) || !ok)return 0;
    if(ok<0)return 2;
    uint32_t words[16],det_word;memcpy(words,out,64);memcpy(&det_word,&det,4);
    for(unsigned i=0;i<16;i++)if((words[i]&0x7f800000u)==0x7f800000u)return 0;
    if((det_word&0x7f800000u)==0x7f800000u)return 0;
    memcpy(output,words,64);*determinant=det_word;return 1;
}
