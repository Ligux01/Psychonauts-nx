/* The whole-game _CIexp, or with -DEXP_KIND=CPP_UNARY_TAN _CItan (runtime/guest/crt_unary_fixture.h), against the real DLL on random
 * doubles. Where the manifest lists a difference, the DLL's value is substituted after checking
 * the runtime's is one unit in the last place away; the digest then has to be the DLL's, which
 * shows every other result is equal. The test writes exp_generator.h and exp_differences.h. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "../../runtime/guest/crt_unary_fixture.h"
#ifndef EXP_KIND
#define EXP_KIND CPP_UNARY_EXP
#endif
static uint32_t state=EXP_SEED;
static uint32_t next(void){uint32_t x=state;x^=x<<13;x^=x>>17;x^=x<<5;state=x;return x;}
static uint32_t word(void){
#include "exp_generator.h"
}
static const uint64_t differences[][2]={
#include "exp_differences.h"
};
int main(void){
 uint64_t fnv=0xcbf29ce484222325ull;
 unsigned listed=0,substituted=0;
 const unsigned count=sizeof differences/sizeof *differences;
 for(unsigned i=0;i<EXP_COUNT;i++){
  const uint32_t high=word(),low=next();
  const uint64_t bits=(uint64_t)high<<32|low;double x;memcpy(&x,&bits,8);
  double stack[8]={0};stack[2]=x;
  if(!cpp_unary_apply(EXP_KIND,stack,2,0x27f)){fprintf(stderr,"refused %016llx\n",(unsigned long long)bits);return 2;}
  uint64_t result;memcpy(&result,&stack[2],8);
  if(listed<count&&differences[listed][0]==i){
   const uint64_t dll=differences[listed][1];
   const int64_t gap=(int64_t)result-(int64_t)dll;
   if(gap!=1&&gap!=-1){fprintf(stderr,"index %u: %016llx against %016llx\n",i,(unsigned long long)result,(unsigned long long)dll);return 3;}
   result=dll;listed++;substituted++;
  }
  const uint32_t words[4]={high,low,(uint32_t)result,(uint32_t)(result>>32)};
  for(unsigned w=0;w<4;w++)for(unsigned b=0;b<4;b++){fnv^=(words[w]>>(8*b))&255;fnv*=0x100000001b3ull;}
 }
 if(listed!=count){fprintf(stderr,"listed %u of %u\n",listed,count);return 4;}
 if(fnv!=EXP_DIGEST){fprintf(stderr,"digest %016llx (%u substituted)\n",(unsigned long long)fnv,substituted);return 1;}
 /* Outside the measured domain, or another control word: refused. */
 double stack[8]={0};stack[0]=600.0;if(cpp_unary_apply(EXP_KIND,stack,0,0x27f))return 5;
 stack[0]=1e-12;if(cpp_unary_apply(EXP_KIND,stack,0,0x27f))return 6;
 stack[0]=1.0;if(cpp_unary_apply(EXP_KIND,stack,0,0x37f))return 7;
 return 0;
}
