/* Finite reached-domain CRT sin/cos; computed results, preserved x87 TOP/CW. */
static int cpp_trig_apply(double stack[8],int top,uint16_t control,unsigned kind){
 static const uint64_t inputs[]={CPP_TRIG_INPUTS};
 if(top<0||top>7||control!=0x27f||kind>2)return 0;
 union{double d;uint64_t u;}input={.d=stack[top]};int found=0;
 /* Measured msvcr90 results: exact bits, never recomputed with host libm. */
 static const uint64_t extra[][3]={CPP_TRIG_EXTRA_ROWS};
 if(kind<2){
  unsigned low=0,high=CPP_TRIG_EXTRA_COUNT;
  while(low<high){
   unsigned middle=low+(high-low)/2u;
   if(extra[middle][0]<input.u)low=middle+1u;else if(extra[middle][0]>input.u)high=middle;
   else{union{uint64_t u;double d;}measured={.u=extra[middle][1u+kind]};stack[top]=measured.d;return 1;}
  }
 }
 for(unsigned i=0;i<sizeof inputs/sizeof *inputs;i++)if(input.u==inputs[i]){found=1;break;}
 if(kind==2)found=input.u==CPP_TAN_INPUT;
 if(!found){
#ifdef SH2_CRT_TRIG_LIBM
  /* Accepted by the project owner: libm differs from msvcr90 by 1 ULP on about 0.2% of inputs. */
  const uint64_t trig_exponent=(input.u>>52)&0x7ffu;
  if(kind<2&&trig_exponent!=0x7ffu&&(trig_exponent||!(input.u<<1))){stack[top]=kind?cos(input.d):sin(input.d);return 1;}
#endif
#ifdef SH2_TRIG_DISCOVERY
  /* Throwaway builds only: log the input and continue with host libm. Never compared or admitted. */
  static unsigned logged;const char *path=getenv("PSYCHONAUTS_TRIG_DISCOVERY_FILE");
  if(kind<2&&path&&logged<1000000u){
   FILE *sink=fopen(path,"a");if(!sink)return 0;fprintf(sink,"%016llx\n",(unsigned long long)input.u);fclose(sink);logged++;
   stack[top]=kind?cos(input.d):sin(input.d);return 1;
  }
#endif
  return 0;
 }
 stack[top]=kind==2?tan(input.d):kind?cos(input.d):sin(input.d);return 1;
}
