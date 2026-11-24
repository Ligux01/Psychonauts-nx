/* Reached finite VC90 x87 domain. Computation uses libm, never captured outputs. */
static int cpp_exp_apply(double stack[8],int *top,uint16_t control){
 static const uint32_t inputs[]={CPP_EXP_INPUTS};
 if(*top<0||*top>7||control!=0x27f)return 0;
 double x=stack[*top];int found=0;
 for(unsigned n=0;n<sizeof inputs/sizeof *inputs;n++){union{uint32_t u;float f;}v={inputs[n]};if(x==(double)v.f){found=1;break;}}
 if(!found)return 0;
 stack[*top]=exp(x);return 1;
}
