#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <math.h>
#include "../../runtime/guest/crt_projection_fixture.h"
struct Row {unsigned kind;uint64_t input,result;uint32_t single;};
static const struct Row rows[]={CPP_PROJECTION_CASES};
int main(void){
 for(unsigned i=0;i<sizeof rows/sizeof *rows;i++)for(int top=0;top<8;top++){
  double stack[8],before[8];for(unsigned j=0;j<8;j++)stack[j]=12.+j;
  union{double d;uint64_t u;}v={.u=rows[i].input};stack[top]=v.d;memcpy(before,stack,sizeof stack);
  if(!cpp_projection_apply(stack,top,0x27f,rows[i].kind))return 91;
  v.d=stack[top];union{float f;uint32_t u;}f={.f=(float)v.d};if(v.u!=rows[i].result||f.u!=rows[i].single)return 92;
  for(unsigned j=0;j<8;j++)if(j!=(unsigned)top&&memcmp(stack+j,before+j,sizeof(double)))return 93;
 }
 for(unsigned kind=0;kind<2;kind++){
  double bad[]={NAN,INFINITY,-INFINITY,-0.0,42.0};
  for(unsigned i=0;i<sizeof bad/sizeof *bad;i++){double stack[8]={0},before[8];stack[3]=bad[i];memcpy(before,stack,sizeof stack);if(cpp_projection_apply(stack,3,0x27f,kind)||memcmp(stack,before,sizeof stack))return 94;}
 }
 double stack[8]={0};if(cpp_projection_apply(stack,-1,0x27f,0)||cpp_projection_apply(stack,8,0x27f,0)||cpp_projection_apply(stack,0,0x37f,0)||cpp_projection_apply(stack,0,0x27f,2))return 95;
 puts("155 VC90 projection cases, stack and negative controls passed");return 0;
}
