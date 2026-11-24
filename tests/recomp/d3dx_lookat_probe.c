/* Exact-bit native and ARM64 replay of the real-DLL D3DXMatrixLookAtRH digest. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "../../runtime/guest/d3dx_lookat_fixture.h"
#ifndef LOOKAT_SEED
#error "LOOKAT_SEED, LOOKAT_COUNT and LOOKAT_DIGEST are required"
#endif
#define CHECK(x) do{if(!(x)){fprintf(stderr,"line %d\n",__LINE__);return 1;}}while(0)
static uint32_t state=LOOKAT_SEED;
static uint32_t next(void){uint32_t x=state;x^=x<<13;x^=x>>17;x^=x<<5;state=x;return x;}
static uint32_t word(void){uint32_t k=next()&7,v=next();if(k==0)return v&0x80000000u;if(k==1)return v&0x807fffffu;return (v&0x807fffffu)|((100+next()%57)<<23);}
static uint64_t fnv=0xcbf29ce484222325ull;
static void mix(const uint32_t *w,unsigned n){for(unsigned i=0;i<n;i++)for(unsigned b=0;b<4;b++){fnv^=(w[i]>>(8*b))&255;fnv*=0x100000001b3ull;}}
int main(void){
 unsigned refused=0;
 for(unsigned c=0;c<LOOKAT_COUNT;c++){
  uint32_t v[9],out[16];
  const unsigned fixed_up=(next()&3)==0;
  for(unsigned i=0;i<9;i++)v[i]=word();
  if(fixed_up){v[6]=0;v[7]=0x3f800000u;v[8]=0;}
  if(!cpp_matrix_look_at_rh(v,v+3,v+6,out,0x27f)){refused++;memset(out,0,sizeof out);}
  mix(v,9);mix(out,16);
 }
 if(refused){fprintf(stderr,"refused %u\n",refused);return 2;}
 if(fnv!=LOOKAT_DIGEST){fprintf(stderr,"digest %016llx\n",(unsigned long long)fnv);return 3;}
 /* The usual camera: eye on +z looking at the origin. */
 const uint32_t eye[3]={0,0,0x40a00000u},at[3]={0,0,0},up[3]={0,0x3f800000u,0};uint32_t out[16];
 CHECK(cpp_matrix_look_at_rh(eye,at,up,out,0x27f));
 /* The axes come from RSQRTSS and one Newton step, so they are near 1, not exactly 1 (the
    digest above shows the DLL does the same); the fixed parts are exact. */
 CHECK(out[3]==0&&out[7]==0&&out[11]==0&&out[15]==0x3f800000u&&out[1]==0&&out[4]==0&&(out[14]>>31)==1u);
 float axis;memcpy(&axis,&out[0],4);CHECK(axis>0.9999f&&axis<1.0001f);
 uint32_t bad[3]={0x7f800000u,0,0};CHECK(!cpp_matrix_look_at_rh(bad,at,up,out,0x27f));CHECK(!cpp_matrix_look_at_rh(eye,at,up,out,0x37f));
 return 0;
}
