/* D3DXMatrixLookAtRH as d3dx9_40.dll computes it on the capture CPU (i7-12700H).
 *
 * The function itself is x87 (RVA 0x1fff50): z = eye - at and the cross products are rounded to
 * 53 bits per operation (the game's control word 0x27F) and stored as floats where the DLL
 * stores them; the dot products with eye sum in the DLL's order. Both normalizations call
 * D3DXVec3Normalize, which the DLL dispatches by CPU; on the capture CPU it is the SSE routine
 * at RVA 0x3e1f25, single precision throughout:
 *   len2 = (x*x + y*y) + z*z; below 2^-46 (or NaN) the result is 0, 0, 0; otherwise
 *   r = RSQRTSS(len2), k = (3 - (r*len2)*r) * (r*0.5), result = (x*k, y*k, z*k).
 * RSQRTSS comes from a table measured exhaustively on that CPU (d3dx_rsqrtss_table.h,
 * tools/windows/capture_rsqrtss.py). Compared against the real DLL in
 * tests/test_d3dx_lookat.py. Another control word or rounding mode, non-finite inputs or
 * results fail closed and leave the output untouched.
 */
#include <fenv.h>
#include "fp_status_hold.h"
#include "d3dx_rsqrtss.h"

static float cpp_lookat_single(double value){volatile float stored=(float)value;return stored;}
static int cpp_lookat_finite(float value){uint32_t word;memcpy(&word,&value,4);return (word&0x7f800000u)!=0x7f800000u;}

/* The SSE D3DXVec3Normalize. Returns 0 for an input it does not admit. */
static int cpp_vec3_normalize_sse(const float in[3],float out[3]){
    volatile float xx=in[0]*in[0],yy=in[1]*in[1],zz=in[2]*in[2];
    volatile float sum=xx+yy;
    volatile float len2=sum+zz;
    if(!(len2>=0x1p-46f)){
        if(len2!=len2)return 0; /* NaN: not admitted */
        out[0]=out[1]=out[2]=0.0f;
        return 1;
    }
    if(!cpp_lookat_finite(len2))return 0;
    const float r=cpp_rsqrtss(len2);
    volatile float t=r*len2;
    t=t*r;
    volatile float h=r*0.5f;
    volatile float k=3.0f-t;
    k=k*h;
    volatile float a=in[0]*k,b=in[1]*k,c=in[2]*k;
    out[0]=a;out[1]=b;out[2]=c;
    return 1;
}

static int cpp_matrix_look_at_rh(const uint32_t eye_words[3],const uint32_t at_words[3],const uint32_t up_words[3],
                                 uint32_t output[16],uint16_t control){
    if(control!=0x27fu || fegetround()!=FE_TONEAREST)return 0;
    for(unsigned i=0;i<3;i++)
        if(((eye_words[i]|0u)&0x7f800000u)==0x7f800000u||(at_words[i]&0x7f800000u)==0x7f800000u||(up_words[i]&0x7f800000u)==0x7f800000u)return 0;
    psynx_fp_status saved;if(psynx_fp_hold(&saved))return 0;
    float eye[3],at[3],up[3];memcpy(eye,eye_words,12);memcpy(at,at_words,12);memcpy(up,up_words,12);
    float z[3]={cpp_lookat_single((double)eye[0]-(double)at[0]),cpp_lookat_single((double)eye[1]-(double)at[1]),
                cpp_lookat_single((double)eye[2]-(double)at[2])};
    int ok=cpp_vec3_normalize_sse(z,z);
    const float cross[3]={cpp_lookat_single((double)z[2]*(double)up[1]-(double)up[2]*(double)z[1]),
                          cpp_lookat_single((double)up[2]*(double)z[0]-(double)up[0]*(double)z[2]),
                          cpp_lookat_single((double)up[0]*(double)z[1]-(double)z[0]*(double)up[1])};
    float x[3];
    ok=ok&&cpp_vec3_normalize_sse(cross,x);
    const float y[3]={cpp_lookat_single((double)z[1]*(double)x[2]-(double)z[2]*(double)x[1]),
                      cpp_lookat_single((double)z[2]*(double)x[0]-(double)z[0]*(double)x[2]),
                      cpp_lookat_single((double)z[0]*(double)x[1]-(double)z[1]*(double)x[0])};
    const float dot_x=cpp_lookat_single(((double)x[0]*(double)eye[0]+(double)x[1]*(double)eye[1])+(double)x[2]*(double)eye[2]);
    const float dot_y=cpp_lookat_single(((double)eye[0]*(double)y[0]+(double)y[1]*(double)eye[1])+(double)eye[2]*(double)y[2]);
    const float dot_z=cpp_lookat_single(((double)eye[0]*(double)z[0]+(double)z[1]*(double)eye[1])+(double)z[2]*(double)eye[2]);
    const float values[16]={x[0],y[0],z[0],0.0f, x[1],y[1],z[1],0.0f, x[2],y[2],z[2],0.0f, -dot_x,-dot_y,-dot_z,1.0f};
    for(unsigned i=0;i<16;i++)ok&=cpp_lookat_finite(values[i]);
    if(psynx_fp_restore(&saved) || !ok)return 0;
    memcpy(output,values,sizeof values);return 1;
}
