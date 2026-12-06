/* D3DXVec4Transform for finite inputs, using D3DX40's (w+z)+(y+x) product order.
 * The random differential against the real DLL lives in test_d3dx_vector.
 * Non-finite inputs or results fail closed: the default-NaN sign differs across
 * host ISAs. SSE status observation is rejected before admission.
 */
#include <fenv.h>
#include "fp_status_hold.h"
static int cpp_vec4_transform(const uint32_t input[4],const uint32_t matrix[16],
                              uint32_t output[4],uint16_t control) {
    if(control!=0x27fu || fegetround()!=FE_TONEAREST)return 0;
    for(unsigned i=0;i<4;i++)if((input[i]&0x7f800000u)==0x7f800000u)return 0;
    for(unsigned i=0;i<16;i++)if((matrix[i]&0x7f800000u)==0x7f800000u)return 0;
    psynx_fp_status saved;if(psynx_fp_hold(&saved))return 0;
    float v[4],m[16];memcpy(v,input,16);memcpy(m,matrix,64);
    volatile float result[4];
    for(unsigned i=0;i<4;i++) {
        volatile float w=v[3]*m[12+i],z=v[2]*m[8+i];
        volatile float y=v[1]*m[4+i],x=v[0]*m[i];
        volatile float wz=w+z,yx=y+x;
        result[i]=wz+yx;
    }
    if(psynx_fp_restore(&saved))return 0;
    uint32_t words[4];memcpy(words,(const void *)result,sizeof words);
    for(unsigned i=0;i<4;i++)if((words[i]&0x7f800000u)==0x7f800000u)return 0;
    memcpy(output,words,sizeof words);return 1;
}
