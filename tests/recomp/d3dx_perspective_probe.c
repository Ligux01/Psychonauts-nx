/* Exact-bit native and ARM64 replay of the real-DLL D3DXMatrixPerspectiveFovRH digest
 * (tools/windows/capture_d3dx_perspective.py). */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "../../runtime/guest/d3dx_projection_fixture.h"
#ifndef PERSPECTIVE_SEED
#error "PERSPECTIVE_SEED, PERSPECTIVE_COUNT, PERSPECTIVE_NON_FINITE and PERSPECTIVE_DIGEST are required"
#endif
static uint32_t state=PERSPECTIVE_SEED;
static uint32_t next(void){uint32_t x=state;x^=x<<13;x^=x>>17;x^=x<<5;state=x;return x;}
static uint32_t word(void){uint32_t k=next()&7,v=next();if(k==0)return v&0x80000000u;if(k==1)return v&0x807fffffu;return (v&0x807fffffu)|((100+next()%57)<<23);}
static uint64_t fnv=0xcbf29ce484222325ull;
static void mix(const uint32_t *w,unsigned n){for(unsigned i=0;i<n;i++)for(unsigned b=0;b<4;b++){fnv^=(w[i]>>(8*b))&255;fnv*=0x100000001b3ull;}}
int main(int argc,char **argv){
 (void)argv;
 unsigned refused=0;
 for(unsigned c=0;c<PERSPECTIVE_COUNT;c++){
  uint32_t v[4],out[16];
  if(next()&1){
   v[0]=(next()&0x7fffffu)|((122u+next()%6u)<<23);v[1]=(next()&0x7fffffu)|((125u+next()%4u)<<23);
   v[2]=(next()&0x7fffffu)|((117u+next()%17u)<<23);v[3]=(next()&0x7fffffu)|(((v[2]>>23)+1u+next()%20u)<<23);
  } else for(unsigned i=0;i<4;i++)v[i]=word();
  const int ok=cpp_projection_matrix(v,out,0x27f);
  if(argc>1&&c<64){printf("%u %d",c,ok);for(unsigned i=0;i<4;i++)printf(" %08x",v[i]);for(unsigned i=0;i<16&&ok;i++)printf(" %08x",out[i]);printf("\n");}
  if(!ok){refused++;continue;}
  mix(v,4);mix(out,16);
 }
 if(refused!=PERSPECTIVE_NON_FINITE){fprintf(stderr,"refused %u\n",refused);return 2;}
 if(fnv!=PERSPECTIVE_DIGEST){fprintf(stderr,"digest %016llx\n",(unsigned long long)fnv);return 3;}
 /* The start-up input keeps its earlier result; another control word is refused. */
 const uint32_t start[4]={0x3f685696u,0x3faaaaabu,0x41200000u,0x47435000u};uint32_t out[16];
 if(!cpp_projection_matrix(start,out,0x27f)||out[11]!=0xbf800000u)return 4;
 if(cpp_projection_matrix(start,out,0x37f))return 5;
 return 0;
}
