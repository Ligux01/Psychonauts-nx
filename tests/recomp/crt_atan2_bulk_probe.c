/* The whole-game _CIatan2 (runtime/guest/crt_atan2_fixture.h) against the real DLL's results on
 * random float pairs, rounded to float as the game stores them: a digest replay. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define SH2_CRT_TRIG_LIBM 1
#define CPP_ATAN2_INPUTS 0x0000000000000000ull,0x3ff0000000000000ull
#include "../../runtime/guest/crt_atan2_fixture.h"
#ifndef ATAN2_SEED
#error "ATAN2_SEED, ATAN2_COUNT and ATAN2_DIGEST are required"
#endif
#define CHECK(x) do{if(!(x)){fprintf(stderr,"line %d\n",__LINE__);return 1;}}while(0)
static uint32_t state=ATAN2_SEED;
static uint32_t next(void){uint32_t x=state;x^=x<<13;x^=x>>17;x^=x<<5;state=x;return x;}
static uint32_t word(void){uint32_t k=next()&15,v=next();if(k==0)return v&0x80000000u;if(k==1)return v&0x807fffffu;return (v&0x807fffffu)|((100+next()%57)<<23);}
static uint64_t fnv=0xcbf29ce484222325ull;
static void mix(uint32_t w){for(unsigned b=0;b<4;b++){fnv^=(w>>(8*b))&255;fnv*=0x100000001b3ull;}}
static float as_float(uint32_t w){float f;memcpy(&f,&w,4);return f;}
int main(void){
 for(unsigned i=0;i<ATAN2_COUNT;i++){
  const uint32_t y=word(),x=word();
  double stack[8]={0};int top=6;
  stack[7]=as_float(y);stack[6]=as_float(x);
  CHECK(cpp_atan2_apply(stack,&top,0x27f));CHECK(top==7);
  const float result=(float)stack[7];uint32_t bits;memcpy(&bits,&result,4);
  mix(y);mix(x);mix(bits);
 }
 CHECK(fnv==ATAN2_DIGEST);
 /* Refused: another control word, a value that is not a float, infinity, NaN. */
 double stack[8]={0};int top=6;stack[7]=1.0;stack[6]=2.0;
 CHECK(!cpp_atan2_apply(stack,&top,0x37f));
 stack[6]=0.1;CHECK(!cpp_atan2_apply(stack,&top,0x27f));
 stack[6]=1.0/0.0;CHECK(!cpp_atan2_apply(stack,&top,0x27f));
 stack[6]=0.0/0.0;CHECK(!cpp_atan2_apply(stack,&top,0x27f));
 CHECK(top==6);
 return 0;
}
