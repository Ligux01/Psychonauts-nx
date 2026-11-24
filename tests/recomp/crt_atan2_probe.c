/* Native and ARM64 exact-bit replay of real VC90 _CIatan2 captures. */
#include <stdint.h>
#include <stdio.h>
#include "../../runtime/guest/crt_atan2_fixture.h"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"line %d\n",__LINE__);return 1;}}while(0)
static const uint64_t expected[]={CPP_ATAN2_EXPECTED};
int main(void){
 static const uint64_t inputs[]={CPP_ATAN2_INPUTS};
 for(unsigned i=0;i<sizeof expected/sizeof *expected;i++){
  union{double d;uint64_t u;}y={.u=inputs[2*i]},x={.u=inputs[2*i+1]},out;
  double stack[8]={0};int top=3;stack[3]=x.d;stack[4]=y.d;
  CHECK(cpp_atan2_apply(stack,&top,0x27f));
  out.d=stack[4];
  if(out.u!=expected[i])fprintf(stderr,"case %u got %016llx want %016llx\n",i,(unsigned long long)out.u,(unsigned long long)expected[i]);
  CHECK(out.u==expected[i]&&top==4);
  double guarded[8]={0};int t=3;guarded[3]=x.d;guarded[4]=y.d;
  CHECK(!cpp_atan2_apply(guarded,&t,0x37f)&&t==3&&guarded[4]==y.d);
  x.u^=1;guarded[3]=x.d;CHECK(!cpp_atan2_apply(guarded,&t,0x27f)&&t==3&&guarded[4]==y.d);
 }
 return 0;
}
