/* Exact-bit native and ARM64 replay of the real-DLL D3DXQuaternionRotationMatrix digest. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "../../runtime/guest/d3dx_quaternion_fixture.h"
#ifndef QUATERNION_SEED
#error "QUATERNION_SEED, QUATERNION_COUNT and QUATERNION_DIGEST are required"
#endif
#define CHECK(x) do{if(!(x)){fprintf(stderr,"line %d\n",__LINE__);return 1;}}while(0)
static uint32_t state=QUATERNION_SEED;
static uint32_t next(void){uint32_t x=state;x^=x<<13;x^=x>>17;x^=x<<5;state=x;return x;}
static uint32_t word(void){uint32_t k=next()&7,v=next();if(k==0)return v&0x80000000u;if(k==1)return v&0x807fffffu;return (v&0x807fffffu)|((100+next()%57)<<23);}
static uint64_t fnv=0xcbf29ce484222325ull;
static void mix(const uint32_t *w,unsigned n){for(unsigned i=0;i<n;i++)for(unsigned b=0;b<4;b++){fnv^=(w[i]>>(8*b))&255;fnv*=0x100000001b3ull;}}
int main(void){
 for(unsigned c=0;c<QUATERNION_COUNT;c++){
  uint32_t m[16],q[4];
  for(unsigned i=0;i<16;i++)m[i]=word();
  CHECK(cpp_quaternion_rotation_matrix(m,q,0x27f));
  mix(m,16);mix(q,4);
 }
 CHECK(fnv==QUATERNION_DIGEST);
 /* Identity, and a half turn about y (trace -1: the d branch, component y). */
 const uint32_t one=0x3f800000u,minus=0xbf800000u;
 uint32_t identity[16]={one,0,0,0,0,one,0,0,0,0,one,0,0,0,0,one},q[4];
 CHECK(cpp_quaternion_rotation_matrix(identity,q,0x27f));
 const uint32_t unit[4]={0,0,0,one};CHECK(!memcmp(q,unit,sizeof q));
 uint32_t turn[16]={minus,0,0,0,0,one,0,0,0,0,minus,0,0,0,0,one};
 CHECK(cpp_quaternion_rotation_matrix(turn,q,0x27f));
 const uint32_t about_y[4]={0,one,0,0};CHECK(!memcmp(q,about_y,sizeof q));
 /* Fail closed, output untouched. */
 uint32_t same[4];memcpy(same,q,sizeof same);
 CHECK(!cpp_quaternion_rotation_matrix(identity,q,0x37f));
 for(unsigned i=0;i<16;i++){uint32_t s=identity[i];identity[i]=0x7f800000u;CHECK(!cpp_quaternion_rotation_matrix(identity,q,0x27f));identity[i]=0x7fc00000u;CHECK(!cpp_quaternion_rotation_matrix(identity,q,0x27f));identity[i]=s;}
 uint32_t huge[16]={0x7f7fffffu,0,0,0,0,0x7f7fffffu,0,0,0,0,0x7f7fffffu,0,0,0,0,one};CHECK(!cpp_quaternion_rotation_matrix(huge,q,0x27f));
 CHECK(!memcmp(q,same,sizeof q));
 CHECK(!fesetround(FE_DOWNWARD));CHECK(!cpp_quaternion_rotation_matrix(identity,q,0x27f));CHECK(fegetround()==FE_DOWNWARD);CHECK(!fesetround(FE_TONEAREST));
 return 0;
}
