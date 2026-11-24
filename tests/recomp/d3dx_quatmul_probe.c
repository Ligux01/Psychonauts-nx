/* Exact-bit native and ARM64 replay of the real-DLL D3DXQuaternionMultiply digest
 * (tools/windows/capture_d3dx_quatmul.py). */
#include <stdint.h>
#include <stdio.h>
#include "../../runtime/guest/d3dx_quatmul_fixture.h"
#ifndef QUATMUL_SEED
#error "QUATMUL_SEED, QUATMUL_COUNT, QUATMUL_NON_FINITE and QUATMUL_DIGEST are required"
#endif
static uint32_t state=QUATMUL_SEED;
static uint32_t next(void){uint32_t x=state;x^=x<<13;x^=x>>17;x^=x<<5;state=x;return x;}
static uint32_t word(void){uint32_t k=next()&7,v=next();if(k==0)return v&0x80000000u;if(k==1)return v&0x807fffffu;return (v&0x807fffffu)|((100+next()%57)<<23);}
static uint64_t fnv=0xcbf29ce484222325ull;
static void mix(const uint32_t *w,unsigned n){for(unsigned i=0;i<n;i++)for(unsigned b=0;b<4;b++){fnv^=(w[i]>>(8*b))&255;fnv*=0x100000001b3ull;}}
int main(int argc,char **argv){
 (void)argv;
 unsigned refused=0;
 for(unsigned c=0;c<QUATMUL_COUNT;c++){
  uint32_t a[4],b[4],out[4];
  for(unsigned i=0;i<4;i++)a[i]=word();
  for(unsigned i=0;i<4;i++)b[i]=word();
  const int ok=cpp_quaternion_multiply(a,b,out);
  if(argc>1&&c<64){printf("%u %d",c,ok);for(unsigned i=0;i<4&&ok;i++)printf(" %08x",out[i]);printf("\n");}
  if(!ok){refused++;continue;}
  mix(a,4);mix(b,4);mix(out,4);
 }
 if(refused!=QUATMUL_NON_FINITE){fprintf(stderr,"refused %u\n",refused);return 2;}
 if(fnv!=QUATMUL_DIGEST){fprintf(stderr,"digest %016llx\n",(unsigned long long)fnv);return 3;}
 return 0;
}
