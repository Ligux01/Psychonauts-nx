#include <stdint.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include "../../runtime/guest/crt_pow_hemisphere_fixture.h"
int main(void){
 const uint32_t inputs[]={CPP_POW_HEMI_INPUTS},floats[]={CPP_HEMI_FLOATS};const uint64_t doubles[]={CPP_HEMI_DOUBLES};
 for(unsigned n=0;n<16;n++)for(int initial=0;initial<8;initial++){
  double stack[8],saved[8];for(unsigned k=0;k<8;k++)stack[k]=12.0+k;union{uint32_t u;float f;}base={inputs[n]},value;
  int index=(initial+1)&7;stack[initial]=1.5;stack[index]=base.f;memcpy(saved,stack,sizeof stack);int top=initial;
  if(!cpp_pow_hemisphere_apply(stack,&top,0x27f)||top!=index)return 91;
  union{double d;uint64_t u;}result={.d=stack[top]};value.f=(float)stack[top];if(result.u!=doubles[n]||value.u!=floats[n])return 92;
  for(int k=0;k<8;k++)if(k!=index&&stack[k]!=saved[k])return 93;
 }
 for(unsigned n=0;n<8;n++){
  double stack[8]={1.5,0.5,12,13,14,15,16,17},saved[8];int top=0;uint16_t cw=0x27f;
  if(n==0)stack[0]=1.;if(n==1)stack[0]=2.;if(n==2)stack[1]=-.0;if(n==3)stack[1]=1.;if(n==4)stack[1]=NAN;if(n==5)stack[1]=.1;if(n==6)cw=0x37f;if(n==7)top=9;
  memcpy(saved,stack,sizeof stack);int before=top;if(cpp_pow_hemisphere_apply(stack,&top,cw)||top!=before||memcmp(saved,stack,sizeof stack))return 94;
 }
 puts("Windows power1.5 results and x87 transitions match");return 0;
}
