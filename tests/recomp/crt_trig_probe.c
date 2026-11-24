#include <stdint.h>
#include <math.h>
#include <string.h>
#include <stdio.h>
#include "../../runtime/guest/crt_trig_fixture.h"
int main(void){
 const uint64_t inputs[]={CPP_TRIG_INPUTS},expected[2][48]={{CPP_SIN_DOUBLES},{CPP_COS_DOUBLES}};const uint32_t floats[2][48]={{CPP_SIN_FLOATS},{CPP_COS_FLOATS}};
 for(unsigned kind=0;kind<2;kind++)for(unsigned n=0;n<48;n++)for(int top=0;top<8;top++){
  double stack[8],before[8];for(unsigned k=0;k<8;k++)stack[k]=12.+k;union{uint64_t u;double d;}v={inputs[n]};stack[top]=v.d;memcpy(before,stack,sizeof stack);
  if(!cpp_trig_apply(stack,top,0x27f,kind))return 91;v.d=stack[top];union{float f;uint32_t u;}f={.f=(float)v.d};if(v.u!=expected[kind][n]||f.u!=floats[kind][n])return 92;
  for(int k=0;k<8;k++)if(k!=top&&memcmp(&before[k],&stack[k],sizeof(double)))return 93;
 }
 double bad[]={NAN,INFINITY,-INFINITY,1.1234567890123457,-2.3456789012345678};
 for(unsigned n=0;n<sizeof bad/sizeof *bad;n++){double s[8]={0},b[8];s[7]=bad[n];memcpy(b,s,sizeof s);if(cpp_trig_apply(s,7,0x27f,0)||memcmp(s,b,sizeof s))return 94;}
 double s[8]={0};if(cpp_trig_apply(s,8,0x27f,0)||cpp_trig_apply(s,0,0x37f,0)||cpp_trig_apply(s,0,0x27f,3))return 95;
 union{uint64_t u;double d;}t={CPP_TAN_INPUT};s[0]=t.d;if(!cpp_trig_apply(s,0,0x27f,2))return 96;t.d=s[0];union{float f;uint32_t u;}tf={.f=(float)t.d};if(t.u!=CPP_TAN_DOUBLE||tf.u!=CPP_TAN_FLOAT)return 97;
 puts("VC90 finite sin/cos result bits, stack and negative controls passed");return 0;
}
