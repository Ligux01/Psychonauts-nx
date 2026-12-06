/* D3DXMatrixPerspectiveFovRH(out, fovy, aspect, zn, zf) as d3dx9_40.dll computes it, for any
 * arguments whose result is finite: measured against the DLL on 65,536 random cases
 * (manifests/windows/d3dx_perspective_windows_reference.json, tests/test_d3dx_perspective.py).
 * A result with an infinite or NaN element is refused (NaN bit patterns differ between host ISAs). */
#include <fenv.h>
#include "fp_status_hold.h"
#include <math.h>
static int cpp_projection_matrix(const uint32_t arguments[4],uint32_t output[16],
                                 uint16_t control) {
    if(control!=0x27fu || fegetround()!=FE_TONEAREST)return 0;
    psynx_fp_status saved;if(psynx_fp_hold(&saved))return 0;
    float a[4];memcpy(a,arguments,sizeof a);
    /* Native D3DX40 stores FSINCOS outputs to binary32 before division.
       x87 PC53 arithmetic is rounded to binary32 at each original store. */
    volatile float half=(float)((double)a[0]*0.5);
    volatile float sine=(float)sin((double)half),cosine=(float)cos((double)half);
    volatile float y=(float)((double)cosine/(double)sine);
    volatile float x=(float)((double)y/(double)a[1]);
    volatile float z=(float)((double)a[3]/((double)a[2]-(double)a[3]));
    volatile float matrix[16]={0};
    matrix[0]=x;matrix[5]=y;matrix[10]=z;matrix[11]=-1.0f;
    matrix[14]=(float)((double)z*(double)a[2]);
    if(psynx_fp_restore(&saved))return 0;
    uint32_t words[16];memcpy(words,(const void *)matrix,sizeof words);
    for(unsigned i=0;i<16;i++)if((words[i]&0x7f800000u)==0x7f800000u)return 0; /* output left as it was */
    memcpy(output,words,sizeof words);
    return 1;
}
