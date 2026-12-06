/* D3DXMatrixRotationQuaternion for finite inputs: binary32 stores of doubled terms
 * and products, 53-bit sums, final binary32 store. Compared against the real DLL in
 * test_d3dx_rotation. Non-finite inputs, intermediates or results fail closed and
 * leave the output untouched.
 */
#include <fenv.h>
#include "fp_status_hold.h"
static float cpp_rotation_single(double value){volatile float stored=(float)value;return stored;}
static int cpp_rotation_finite(float value){uint32_t word;memcpy(&word,&value,4);return (word&0x7f800000u)!=0x7f800000u;}
static int cpp_matrix_rotation_quaternion(const uint32_t input[4],uint32_t output[16],uint16_t control){
    if(control!=0x27fu || fegetround()!=FE_TONEAREST)return 0;
    for(unsigned i=0;i<4;i++)if((input[i]&0x7f800000u)==0x7f800000u)return 0;
    psynx_fp_status saved;if(psynx_fp_hold(&saved))return 0;
    float q[4];memcpy(q,input,16);
    const double x=q[0],y=q[1],z=q[2],w=q[3];
    const float x2=cpp_rotation_single(x+x),y2=cpp_rotation_single(y+y),z2=cpp_rotation_single(z+z);
    const float wx=cpp_rotation_single(w*(double)x2),wy=cpp_rotation_single(w*(double)y2),wz=cpp_rotation_single(w*(double)z2);
    const float xx=cpp_rotation_single(x*(double)x2),xy=cpp_rotation_single(x*(double)y2),xz=cpp_rotation_single(x*(double)z2);
    const float yy=cpp_rotation_single(y*(double)y2),yz=cpp_rotation_single(y*(double)z2),zz=cpp_rotation_single(z*(double)z2);
    const float terms[12]={x2,y2,z2,wx,wy,wz,xx,xy,xz,yy,yz,zz};
    int finite=1;for(unsigned i=0;i<12;i++)finite&=cpp_rotation_finite(terms[i]);
    volatile double one_xx=1.0-(double)xx,one_yy=1.0-(double)yy;
    const float values[16]={
        cpp_rotation_single(one_yy-(double)zz),cpp_rotation_single((double)xy+(double)wz),cpp_rotation_single((double)xz-(double)wy),0.0f,
        cpp_rotation_single((double)xy-(double)wz),cpp_rotation_single(one_xx-(double)zz),cpp_rotation_single((double)yz+(double)wx),0.0f,
        cpp_rotation_single((double)xz+(double)wy),cpp_rotation_single((double)yz-(double)wx),cpp_rotation_single(one_xx-(double)yy),0.0f,
        0.0f,0.0f,0.0f,1.0f};
    for(unsigned i=0;i<16;i++)finite&=cpp_rotation_finite(values[i]);
    if(psynx_fp_restore(&saved) || !finite)return 0;
    memcpy(output,values,sizeof values);return 1;
}
