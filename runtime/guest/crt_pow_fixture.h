/* Exact captured identity domain, not a general pow implementation. */
static int cpp_pow_one_admitted(double base,double exponent,uint16_t control){
 static const uint32_t inputs[256]={CPP_POW_ONE_INPUTS};
 union{double f;uint64_t u;}bits={.f=base};
 if(control!=0x27f||exponent!=1.0||(bits.u>>63))return 0;
 for(unsigned n=0;n<256;n++){union{uint32_t u;float f;}value={inputs[n]};if(base==(double)value.f)return 1;}
 return 0;
}

static int cpp_pow_one_apply(double stack[8],int *top,uint16_t control){
 if(*top<0||*top>7||!cpp_pow_one_admitted(stack[(*top+1)&7],stack[*top],control))return 0;
 *top=(*top+1)&7;return 1;
}
