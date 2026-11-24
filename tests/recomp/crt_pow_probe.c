#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "../../runtime/guest/crt_pow_fixture.h"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"power contract assertion %d\n",__LINE__);return 91;}}while(0)
int main(void){
 static const uint32_t inputs[256]={CPP_POW_ONE_INPUTS};
 for(int t=0;t<8;t++)for(unsigned n=0;n<256;n++){
  double stack[8]={13,14,15,16,17,18,19,20},saved[8];union{uint32_t u;float f;}base={inputs[n]};stack[t]=1;stack[(t+1)&7]=base.f;memcpy(saved,stack,sizeof stack);int top=t;
  CHECK(cpp_pow_one_apply(stack,&top,0x27f)&&top==((t+1)&7)&&!memcmp(saved,stack,sizeof stack));
 }
 for(unsigned k=0;k<5;k++){
  double stack[8]={1,0,13,14,15,16,17,18},saved[8];int top=0;uint16_t cw=0x27f;
  if(k==0)stack[0]=2;if(k==1)stack[1]=-0.;if(k==2)stack[1]=.1;if(k==3)cw=0x37f;if(k==4)top=8;
  memcpy(saved,stack,sizeof stack);int before=top;CHECK(!cpp_pow_one_apply(stack,&top,cw)&&top==before&&!memcmp(saved,stack,sizeof stack));
 }
 puts("Captured power-one domain:2048 exact stack transitions; unsupported states unchanged");return 0;
}
