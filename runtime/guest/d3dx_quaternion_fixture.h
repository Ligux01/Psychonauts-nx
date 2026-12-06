/* D3DXQuaternionRotationMatrix as d3dx9_40.dll computes it on the capture CPU: the x87 routine
 * at RVA 0x200881 (the export jumps through a pointer the DLL sets on first use), which reads
 * only the upper 3x3 of the matrix:
 *   t = m00 + m11 + m22 (stored as float); if t > 0:
 *     s = sqrt(t + 1) * 0.5 = w, r = 0.25 / s, x = (m12 - m21) r, y = (m20 - m02) r, z = (m01 - m10) r
 *   otherwise the largest of d0 = m00 - m11 - m22, d1 = m11 - m00 - m22, d2 = m22 - (m00 + m11)
 *   (ties to the earlier one) gives component i, and its two successors j, k (i -> j -> k cyclic):
 *     s = sqrt(d_i + 1) * 0.5 = q_i, r = 0.25 / s,
 *     q_j = (m_ji + m_ij) r, q_k = (m_ki + m_ik) r, w = (m_jk - m_kj) r
 * Every named value is stored as float; each operation rounds to 53 bits (the game's x87 control
 * word 0x27F) and the square root is msvcrt's _CIsqrt, correctly rounded. For finite floats
 * double arithmetic gives the same bits: no intermediate leaves the double range and the square
 * root's argument is at least 1. Compared against the real DLL in tests/test_d3dx_quaternion.py.
 * Another control word, rounding mode, a non-finite input or a non-finite result fails closed and
 * leaves the output untouched.
 */
#include <fenv.h>
#include "fp_status_hold.h"
#include <math.h>
static float cpp_quaternion_single(double value){volatile float stored=(float)value;return stored;}
static int cpp_quaternion_finite(float value){uint32_t word;memcpy(&word,&value,4);return (word&0x7f800000u)!=0x7f800000u;}
static int cpp_quaternion_rotation_matrix(const uint32_t input[16],uint32_t output[4],uint16_t control){
    if(control!=0x27fu || fegetround()!=FE_TONEAREST)return 0;
    for(unsigned i=0;i<16;i++)if((input[i]&0x7f800000u)==0x7f800000u)return 0;
    psynx_fp_status saved;if(psynx_fp_hold(&saved))return 0;
    float m[16],q[4];memcpy(m,input,sizeof m);
    const float t=cpp_quaternion_single((double)m[0]+(double)m[5]+(double)m[10]);
    float s,r;
    if(t>0.0f){
        s=cpp_quaternion_single((double)t+1.0);
        s=cpp_quaternion_single(sqrt((double)s));
        s=cpp_quaternion_single((double)s*0.5);
        q[3]=s;
        r=cpp_quaternion_single(0.25/(double)s);
        q[0]=cpp_quaternion_single(((double)m[6]-(double)m[9])*(double)r);
        q[1]=cpp_quaternion_single(((double)m[8]-(double)m[2])*(double)r);
        q[2]=cpp_quaternion_single(((double)m[1]-(double)m[4])*(double)r);
    }else{
        static const unsigned next[3]={1,2,0};
        const float d[3]={cpp_quaternion_single((double)m[0]-(double)m[5]-(double)m[10]),
                          cpp_quaternion_single((double)m[5]-(double)m[0]-(double)m[10]),
                          cpp_quaternion_single((double)m[10]-((double)m[0]+(double)m[5]))};
        unsigned i=d[1]>d[0]?1u:0u;
        if(d[2]>d[i])i=2u;
        const unsigned j=next[i],k=next[j];
        s=cpp_quaternion_single((double)d[i]+1.0);
        s=cpp_quaternion_single(sqrt((double)s));
        s=cpp_quaternion_single((double)s*0.5);
        q[i]=s;
        r=cpp_quaternion_single(0.25/(double)s);
        q[j]=cpp_quaternion_single(((double)m[4*j+i]+(double)m[4*i+j])*(double)r);
        q[k]=cpp_quaternion_single(((double)m[4*k+i]+(double)m[4*i+k])*(double)r);
        q[3]=cpp_quaternion_single(((double)m[4*j+k]-(double)m[4*k+j])*(double)r);
    }
    int finite=cpp_quaternion_finite(t)&cpp_quaternion_finite(s)&cpp_quaternion_finite(r);
    for(unsigned i=0;i<4;i++)finite&=cpp_quaternion_finite(q[i]);
    if(psynx_fp_restore(&saved) || !finite)return 0;
    memcpy(output,q,sizeof q);return 1;
}
