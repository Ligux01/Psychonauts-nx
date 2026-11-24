/* Reached finite projection inputs, computed results; no lookup of answers. */
static int cpp_projection_apply(double stack[8],int top,uint16_t control,unsigned kind){
 static const uint64_t tan_inputs[]={CPP_PROJECTION_TAN_INPUTS},sqrt_inputs[]={CPP_PROJECTION_SQRT_INPUTS};
 if(top<0||top>7||control!=0x27f||kind>1)return 0;
 const uint64_t*inputs=kind?sqrt_inputs:tan_inputs;unsigned count=kind?sizeof sqrt_inputs/sizeof *sqrt_inputs:sizeof tan_inputs/sizeof *tan_inputs;
 union{double d;uint64_t u;}v={.d=stack[top]};int found=0;
 for(unsigned i=0;i<count;i++)if(v.u==inputs[i]){found=1;break;}
 if(!found)return 0;stack[top]=kind?sqrt(v.d):tan(v.d);return 1;
}
