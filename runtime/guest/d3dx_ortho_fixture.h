/* D3DXMatrixOrthoRH as d3dx9_40.dll computes it (x87, RVA 0x200586; no CPU dispatch), with the
 * game's control word 0x27F (53-bit rounding per operation):
 *   m00 = 2/w, m11 = 2/h, each stored as float;
 *   q = 1/(zn - zf), dividing by the unrounded difference, stored as float;
 *   m22 = q, m32 = q*zn (stored as float), m33 = 1, every other element 0.
 * Compared against the real DLL in tests/test_d3dx_ortho.py. Another control word or rounding
 * mode, non-finite inputs or results fail closed and leave the output untouched. */
#include <fenv.h>
#include "fp_status_hold.h"
static float cpp_ortho_single(double value){volatile float stored=(float)value;return stored;}
static int cpp_ortho_finite(float value){uint32_t word;memcpy(&word,&value,4);return (word&0x7f800000u)!=0x7f800000u;}
static int cpp_matrix_ortho_rh(const uint32_t input[4],uint32_t output[16],uint16_t control){
    if(control!=0x27fu || fegetround()!=FE_TONEAREST)return 0;
    for(unsigned i=0;i<4;i++)if((input[i]&0x7f800000u)==0x7f800000u)return 0;
    psynx_fp_status saved;if(psynx_fp_hold(&saved))return 0;
    float in[4];memcpy(in,input,sizeof in); /* w, h, zn, zf */
    const float m00=cpp_ortho_single(2.0/(double)in[0]),m11=cpp_ortho_single(2.0/(double)in[1]);
    const float q=cpp_ortho_single(1.0/((double)in[2]-(double)in[3]));
    const float m32=cpp_ortho_single((double)q*(double)in[2]);
    const float values[16]={m00,0,0,0, 0,m11,0,0, 0,0,q,0, 0,0,m32,1.0f};
    int finite=1;for(unsigned i=0;i<16;i++)finite&=cpp_ortho_finite(values[i]);
    if(psynx_fp_restore(&saved) || !finite)return 0;
    memcpy(output,values,sizeof values);return 1;
}
