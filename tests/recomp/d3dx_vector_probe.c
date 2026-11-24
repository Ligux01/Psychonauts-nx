/* Exact-bit native and ARM64 replay of the real-DLL D3DXVec4Transform digest. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <fenv.h>
#include "../../runtime/guest/d3dx_vector_fixture.h"
#ifndef VECTOR_SEED
#error "VECTOR_SEED, VECTOR_COUNT and VECTOR_DIGEST are required"
#endif
#define CHECK(x) do{if(!(x)){fprintf(stderr,"line %d\n",__LINE__);return 1;}}while(0)
static uint32_t state=VECTOR_SEED;
static uint32_t next(void){uint32_t x=state;x^=x<<13;x^=x>>17;x^=x<<5;state=x;return x;}
static uint32_t word(void){uint32_t k=next()&7,v=next();if(k==0)return v&0x80000000u;if(k==1)return v&0x807fffffu;return (v&0x807fffffu)|((100+next()%57)<<23);}
static uint64_t fnv=0xcbf29ce484222325ull;
static void mix(const uint32_t *w,unsigned n){for(unsigned i=0;i<n;i++)for(unsigned b=0;b<4;b++){fnv^=(w[i]>>(8*b))&255;fnv*=0x100000001b3ull;}}
int main(void){
 for(unsigned c=0;c<VECTOR_COUNT;c++){
  uint32_t w[20],out[4];
  for(unsigned i=0;i<20;i++)w[i]=word();
  CHECK(cpp_vec4_transform(w,w+4,out,0x27f));
  mix(w,20);mix(out,4);
 }
 CHECK(fnv==VECTOR_DIGEST);
 /* Fail-closed domain: output must stay untouched and the environment restored. */
 uint32_t v[4]={0x3f800000u,0x3f800000u,0x3f800000u,0x3f800000u},m[16]={0},out[4]={1,2,3,4},same[4]={1,2,3,4};
 CHECK(!cpp_vec4_transform(v,m,out,0x37f));
 for(unsigned i=0;i<4;i++){uint32_t s=v[i];v[i]=0x7f800000u;CHECK(!cpp_vec4_transform(v,m,out,0x27f));v[i]=0x7fc00000u;CHECK(!cpp_vec4_transform(v,m,out,0x27f));v[i]=s;}
 for(unsigned i=0;i<16;i++){uint32_t s=m[i];m[i]=0xff800000u;CHECK(!cpp_vec4_transform(v,m,out,0x27f));m[i]=s;}
 CHECK(!memcmp(out,same,16));
 m[0]=0x7f7fffffu;v[0]=0x7f7fffffu;CHECK(!cpp_vec4_transform(v,m,out,0x27f));CHECK(!memcmp(out,same,16));
 v[0]=0x3f800000u;m[0]=0x3f800000u;
 CHECK(!fesetround(FE_DOWNWARD));CHECK(!cpp_vec4_transform(v,m,out,0x27f));CHECK(fegetround()==FE_DOWNWARD);CHECK(!fesetround(FE_TONEAREST));
 feclearexcept(FE_ALL_EXCEPT);feraiseexcept(FE_INVALID);int flags=fetestexcept(FE_ALL_EXCEPT);
 CHECK(cpp_vec4_transform(v,m,out,0x27f));CHECK(fetestexcept(FE_ALL_EXCEPT)==flags);
 return 0;
}
