/* Exact-bit native and ARM64 replay of the real-DLL D3DXMatrixRotationQuaternion digest. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "../../runtime/guest/d3dx_rotation_fixture.h"
#ifndef ROTATION_SEED
#error "ROTATION_SEED, ROTATION_COUNT and ROTATION_DIGEST are required"
#endif
#define CHECK(x) do{if(!(x)){fprintf(stderr,"line %d\n",__LINE__);return 1;}}while(0)
static uint32_t state=ROTATION_SEED;
static uint32_t next(void){uint32_t x=state;x^=x<<13;x^=x>>17;x^=x<<5;state=x;return x;}
static uint32_t word(void){uint32_t k=next()&7,v=next();if(k==0)return v&0x80000000u;if(k==1)return v&0x807fffffu;return (v&0x807fffffu)|((100+next()%57)<<23);}
static uint64_t fnv=0xcbf29ce484222325ull;
static void mix(const uint32_t *w,unsigned n){for(unsigned i=0;i<n;i++)for(unsigned b=0;b<4;b++){fnv^=(w[i]>>(8*b))&255;fnv*=0x100000001b3ull;}}
int main(void){
 for(unsigned c=0;c<ROTATION_COUNT;c++){
  uint32_t q[4],out[16];
  for(unsigned i=0;i<4;i++)q[i]=word();
  CHECK(cpp_matrix_rotation_quaternion(q,out,0x27f));
  mix(q,4);mix(out,16);
 }
 CHECK(fnv==ROTATION_DIGEST);
 uint32_t identity[4]={0,0,0,0x3f800000u},out[16];memset(out,0x55,sizeof out);
 const uint32_t expected[16]={0x3f800000u,0,0,0,0,0x3f800000u,0,0,0,0,0x3f800000u,0,0,0,0,0x3f800000u};
 CHECK(cpp_matrix_rotation_quaternion(identity,out,0x27f));CHECK(!memcmp(out,expected,sizeof out));
 uint32_t same[16];memcpy(same,out,sizeof same);
 CHECK(!cpp_matrix_rotation_quaternion(identity,out,0x37f));
 for(unsigned i=0;i<4;i++){uint32_t s=identity[i];identity[i]=0x7f800000u;CHECK(!cpp_matrix_rotation_quaternion(identity,out,0x27f));identity[i]=0x7fc00000u;CHECK(!cpp_matrix_rotation_quaternion(identity,out,0x27f));identity[i]=s;}
 uint32_t huge[4]={0x7f7fffffu,0,0,0};CHECK(!cpp_matrix_rotation_quaternion(huge,out,0x27f));
 CHECK(!memcmp(out,same,sizeof out));
 CHECK(!fesetround(FE_DOWNWARD));CHECK(!cpp_matrix_rotation_quaternion(identity,out,0x27f));CHECK(fegetround()==FE_DOWNWARD);CHECK(!fesetround(FE_TONEAREST));
 return 0;
}
