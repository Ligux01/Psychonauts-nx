/* Exact-bit native and ARM64 replay of the real-DLL D3DXMatrixOrthoRH digest. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "../../runtime/guest/d3dx_ortho_fixture.h"
#ifndef ORTHO_SEED
#error "ORTHO_SEED, ORTHO_COUNT, ORTHO_NON_FINITE and ORTHO_DIGEST are required"
#endif
#define CHECK(x) do{if(!(x)){fprintf(stderr,"line %d\n",__LINE__);return 1;}}while(0)
static uint32_t state=ORTHO_SEED;
static uint32_t next(void){uint32_t x=state;x^=x<<13;x^=x>>17;x^=x<<5;state=x;return x;}
static uint32_t word(void){uint32_t k=next()&7,v=next();if(k==0)return v&0x80000000u;if(k==1)return v&0x807fffffu;return (v&0x807fffffu)|((100+next()%57)<<23);}
static uint64_t fnv=0xcbf29ce484222325ull;
static void mix(const uint32_t *w,unsigned n){for(unsigned i=0;i<n;i++)for(unsigned b=0;b<4;b++){fnv^=(w[i]>>(8*b))&255;fnv*=0x100000001b3ull;}}
int main(void){
 unsigned refused=0;
 for(unsigned c=0;c<ORTHO_COUNT;c++){
  uint32_t v[4],out[16];
  const unsigned fixed_view=(next()&3)==0;
  for(unsigned i=0;i<4;i++)v[i]=word();
  if(fixed_view){v[0]=0x44200000u;v[1]=0x43f00000u;}
  if(!cpp_matrix_ortho_rh(v,out,0x27f)){refused++;continue;}
  mix(v,4);mix(out,16);
 }
 if(refused!=ORTHO_NON_FINITE){fprintf(stderr,"refused %u\n",refused);return 2;}
 if(fnv!=ORTHO_DIGEST){fprintf(stderr,"digest %016llx\n",(unsigned long long)fnv);return 3;}
 const uint32_t view[4]={0x44200000u,0x43f00000u,0,0x3f800000u};uint32_t out[16];
 CHECK(cpp_matrix_ortho_rh(view,out,0x27f));
 CHECK(out[0]==0x3b4ccccdu&&out[10]==0xbf800000u&&out[15]==0x3f800000u);
 CHECK(!cpp_matrix_ortho_rh(view,out,0x37f));
 return 0;
}
