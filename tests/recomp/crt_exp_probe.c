#include <stdint.h>
#include <math.h>
#include <string.h>
#include <stdio.h>
#include "../../runtime/guest/crt_exp_fixture.h"
int main(void){
 const uint32_t inputs[]={CPP_TEST_INPUTS},floats[]={CPP_TEST_FLOATS};const uint64_t doubles[]={CPP_TEST_DOUBLES};
 for(unsigned n=0;n<256;n++)for(int initial=0;initial<8;initial++){
  union{uint32_t u;float f;}arg={inputs[n]},result;union{double f;uint64_t u;}d;
  double stack[8],before[8];for(unsigned k=0;k<8;k++)stack[k]=123.0+k;stack[initial]=arg.f;memcpy(before,stack,sizeof stack);int top=initial;
  if(!cpp_exp_apply(stack,&top,0x27f)||top!=initial)return 91;
  d.f=stack[top];result.f=(float)d.f;if(d.u!=doubles[n]||result.u!=floats[n])return 92;
  for(int k=0;k<8;k++)if(k!=initial&&stack[k]!=before[k])return 93;
 }
 double bad[]={NAN,INFINITY,-INFINITY,0.0,-0.0,1.0,-4.0,-1.0};
 for(unsigned n=0;n<sizeof bad/sizeof *bad;n++){
  double stack[8]={0},copy[8];stack[7]=bad[n];memcpy(copy,stack,sizeof stack);int top=7;
  if(cpp_exp_apply(stack,&top,0x27f)||top!=7||memcmp(stack,copy,sizeof stack))return 94;
 }
 double stack[8]={0};union{uint32_t u;float f;}arg={inputs[0]};stack[7]=arg.f;int top=7;
 if(cpp_exp_apply(stack,&top,0x37f)||stack[7]!=arg.f||top!=7)return 95;
 top=8;if(cpp_exp_apply(stack,&top,0x27f))return 96;
 puts("VC90 exponential result bits, stack and guarded negatives passed");return 0;
}
