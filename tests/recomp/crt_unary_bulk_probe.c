/* The whole-game unary x87 math (runtime/guest/crt_unary_fixture.h) against the real DLL's
 * float-rounded results: a digest replay. UNARY_KIND, UNARY_SEED, UNARY_COUNT, UNARY_DIGEST and
 * the generator body (unary_generator.h, from the manifest) come from the test. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "../../runtime/guest/crt_unary_fixture.h"
static uint32_t state=UNARY_SEED;
static uint32_t next(void){uint32_t x=state;x^=x<<13;x^=x>>17;x^=x<<5;state=x;return x;}
static uint32_t word(void){
#include "unary_generator.h"
}
int main(void){
 uint64_t fnv=0xcbf29ce484222325ull;
 for(unsigned i=0;i<UNARY_COUNT;i++){
  const uint32_t x=word();float f;memcpy(&f,&x,4);
  double stack[8]={0};stack[3]=f;
  if(!cpp_unary_apply(UNARY_KIND,stack,3,0x27f)){fprintf(stderr,"refused %08x\n",x);return 2;}
  const float r=(float)stack[3];uint32_t bits;memcpy(&bits,&r,4);
  const uint32_t words[2]={x,bits};
  for(unsigned w=0;w<2;w++)for(unsigned b=0;b<4;b++){fnv^=(words[w]>>(8*b))&255;fnv*=0x100000001b3ull;}
 }
 if(fnv!=UNARY_DIGEST){fprintf(stderr,"digest %016llx\n",(unsigned long long)fnv);return 1;}
 double stack[8]={0};
 stack[0]=0.1;if(cpp_unary_apply(UNARY_KIND,stack,0,0x27f))return 3;        /* not a float */
 stack[0]=1.0/0.0;if(cpp_unary_apply(UNARY_KIND,stack,0,0x27f))return 4;    /* infinity */
 stack[0]=0.5;if(cpp_unary_apply(UNARY_KIND,stack,0,0x37f))return 5;        /* control word */
 if(UNARY_KIND<=CPP_UNARY_ASIN){stack[0]=2.0;if(cpp_unary_apply(UNARY_KIND,stack,0,0x27f))return 6;}
 if(UNARY_KIND>=CPP_UNARY_LOG){stack[0]=0.0;if(cpp_unary_apply(UNARY_KIND,stack,0,0x27f))return 7;stack[0]=-1.0;if(cpp_unary_apply(UNARY_KIND,stack,0,0x27f))return 8;}
 return 0;
}
