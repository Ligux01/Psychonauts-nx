/* Authored finite radians from the reached sample generator; no game bodies. */
extern void probe_trig(void*,double,unsigned*);
__asm__(".text\n.globl _probe_trig\n_probe_trig:\n"
 "pushl %ebp\nmovl %esp,%ebp\npushl %ebx\npushl %esi\npushl %edi\n"
 "movl 20(%ebp),%edi\nmovl 8(%ebp),%esi\n"
 "fninit\nsubl $4,%esp\nmovw $0x027f,(%esp)\nfldcw (%esp)\naddl $4,%esp\n"
 "fld1\nfldl 12(%ebp)\nfnstsw %ax\nmovzwl %ax,%eax\nmovl %eax,0(%edi)\nfnstcw 4(%edi)\nmovl %esp,8(%edi)\n"
 "call *%esi\nmovl %esp,12(%edi)\nfnstsw %ax\nmovzwl %ax,%eax\nmovl %eax,28(%edi)\nfnstcw 32(%edi)\n"
 "fstpt 56(%edi)\nfldt 56(%edi)\nfstpl 68(%edi)\nfldt 56(%edi)\nfstps 36(%edi)\nfstps 40(%edi)\n"
 "popl %edi\npopl %esi\npopl %ebx\npopl %ebp\nret\n");
static void capture_trig(HMODULE crt,void*power){
 void*functions[]={GetProcAddress(crt,"_CIsin"),GetProcAddress(crt,"_CIcos")};if(!functions[0]||!functions[1])ExitProcess(98);
 const double factor=0.017453292519943295;
 for(unsigned i=0;i<48;i++){
  volatile float angle;
  if(i<32){angle=(float)i*11.25f;if((i&1)&&angle>180.0f)angle-=360.0f;}
  else{unsigned r[20]={0};union{unsigned u;float f;}v;probe_pow(power,(float)(i-32)/16.0f,1.5f,r);v.u=r[9];volatile float phi=(1.0f-v.f)*90.0f;angle=phi+90.0f;}
  union{double d;unsigned u[2];}argument;argument.d=(double)angle*factor;char k[48];key(k,"trig_input_lo_",i);hex(k,argument.u[0]);key(k,"trig_input_hi_",i);hex(k,argument.u[1]);
  for(unsigned kind=0;kind<2;kind++){
   unsigned r[20]={0};probe_trig(functions[kind],argument.d,r);
   if((r[0]>>11&7)!=6||(r[7]>>11&7)!=6||r[1]!=0x27f||r[8]!=0x27f||r[2]!=r[3]||r[10]!=0x3f800000)ExitProcess(99);
   const char*prefix=kind?"cos_result_":"sin_result_";key(k,prefix,i);hex(k,r[9]);key(k,kind?"cos_double_lo_":"sin_double_lo_",i);hex(k,r[17]);key(k,kind?"cos_double_hi_":"sin_double_hi_",i);hex(k,r[18]);key(k,kind?"cos_extended_lo_":"sin_extended_lo_",i);hex(k,r[14]);key(k,kind?"cos_extended_hi_":"sin_extended_hi_",i);hex(k,r[15]);key(k,kind?"cos_extended_se_":"sin_extended_se_",i);hex(k,r[16]&65535);
  }
 }

 {union{unsigned u;float f;}v={0x3e860a92};unsigned r[20]={0};void*fn=GetProcAddress(crt,"_CItan");if(!fn)ExitProcess(100);probe_trig(fn,(double)v.f,r);
 if((r[0]>>11&7)!=6||(r[7]>>11&7)!=6||r[1]!=0x27f||r[8]!=0x27f||r[2]!=r[3]||r[10]!=0x3f800000)ExitProcess(101);
 hex("tan_input_float",v.u);hex("tan_result",r[9]);hex("tan_double_lo",r[17]);hex("tan_double_hi",r[18]);hex("tan_extended_lo",r[14]);hex("tan_extended_hi",r[15]);hex("tan_extended_se",r[16]&65535);}

 {static const unsigned inputs[][3]={{1u,0xe0000000u,0x3ff20aceu},{0u,0x80000000u,0xbfb015bfu},{1u,0x20000000u,0x3fc06705u},{0u,0xa0000000u,0xbfa57254u},{1u,0xe0000000u,0x3fc05dcfu},{0u,0x80000000u,0xbf957254u},{1u,0xc0000000u,0x3fc0584cu},{0u,0x00000000u,0x3e300000u},{1u,0x00000000u,0x3fc05677u},{0u,0x00000000u,0x3f957255u},{0u,0xe0000000u,0x3fa57254u},{0u,0xa0000000u,0x3fb015bfu},{0u,0xc0000000u,0x3fb57254u},{1u,0x00000000u,0x3fc073f5u},{0u,0x00000000u,0x3fbaceeau},{1u,0x00000000u,0x3fc084abu},{0u,0xa0000000u,0x3fc015bfu},{1u,0xa0000000u,0x3fc09936u},{0u,0x40000000u,0x3fc2c40au},{1u,0x80000000u,0x3fc0b1aau},{0u,0xe0000000u,0x3fc57254u},{1u,0x40000000u,0x3fc0ce1du},{0u,0x80000000u,0x3fc8209fu},{1u,0xa0000000u,0x3fc0eea9u},{0u,0x20000000u,0x3fcaceeau},{1u,0x00000000u,0x3fc1136eu},{0u,0xc0000000u,0x3fcd7d34u},{1u,0xc0000000u,0x3fc13c8du},{0u,0xa0000000u,0x3fd015bfu},{1u,0x60000000u,0x3fc16a30u},{0u,0xe0000000u,0x3fd16ce4u},{1u,0xc0000000u,0x3fc19c82u},{0u,0x20000000u,0x3fd2c40au},{1u,0x00000000u,0x3fc1d3b7u},{0u,0x60000000u,0x3fd41b2fu},{1u,0x00000000u,0x3fc21005u},{0u,0xa0000000u,0x3fd57254u},{1u,0xe0000000u,0x3fc251aau},{0u,0xe0000000u,0x3fd6c979u},{1u,0x00000000u,0x3fc298eeu},{0u,0x20000000u,0x3fd8209fu},{1u,0x80000000u,0x3fc2e61au},{0u,0x60000000u,0x3fd977c4u},{1u,0x80000000u,0x3fc33985u},{0u,0xa0000000u,0x3fdacee9u},{1u,0x80000000u,0x3fc3938cu},{0u,0xe0000000u,0x3fdc260eu},{1u,0x40000000u,0x3fc3f497u},{0u,0x20000000u,0x3fdd7d34u},{1u,0x80000000u,0x3fc45d18u},{0u,0x60000000u,0x3fded459u},{1u,0x40000000u,0x3fc4cd8fu},{0u,0x60000000u,0x3fe015bfu},{1u,0x20000000u,0x3fc54688u},{0u,0x00000000u,0x3fe0c152u},{1u,0x80000000u,0x3fc5c89eu},{0u,0xa0000000u,0x3fe16ce4u},{1u,0x80000000u,0x3fc6547fu},{0u,0x40000000u,0x3fe21877u},{1u,0xa0000000u,0x3fc6eaeau},{0u,0xe0000000u,0x3fe2c409u},{1u,0xa0000000u,0x3fc78cb5u},{0u,0x80000000u,0x3fe36f9cu},{1u,0xc0000000u,0x3fc83acdu},{0u,0x20000000u,0x3fe41b2fu},{1u,0x80000000u,0x3fc8f63cu},{0u,0xc0000000u,0x3fe4c6c1u},{1u,0xe0000000u,0x3fc9c029u},{0u,0x60000000u,0x3fe57254u},{1u,0x60000000u,0x3fca99e2u},{0u,0x00000000u,0x3fe61de7u},{1u,0x80000000u,0x3fcb84dau},{0u,0xa0000000u,0x3fe6c979u},{1u,0x80000000u,0x3fcc82b5u},{0u,0x40000000u,0x3fe7750cu},{1u,0x20000000u,0x3fcd954du},{0u,0xe0000000u,0x3fe8209eu},{1u,0x20000000u,0x3fcebeb8u},{0u,0x80000000u,0x3fe8cc31u},{1u,0x40000000u,0x3fd000abu},{0u,0x20000000u,0x3fe977c4u},{1u,0x60000000u,0x3fd0afedu},{0u,0xc0000000u,0x3fea2356u},{1u,0x00000000u,0x3fd16eadu},{0u,0x60000000u,0x3feacee9u},{1u,0x80000000u,0x3fd23eaeu},{0u,0x00000000u,0x3feb7a7cu},{1u,0x00000000u,0x3fd321f9u},{0u,0xa0000000u,0x3fec260eu},{1u,0xc0000000u,0x3fd41ae4u},{0u,0x40000000u,0x3fecd1a1u},{1u,0x00000000u,0x3fd52c29u},{0u,0xe0000000u,0x3fed7d33u},{1u,0x20000000u,0x3fd658efu},{0u,0x80000000u,0x3fee28c6u},{1u,0x00000000u,0x3fd7a4eau},{0u,0x20000000u,0x3feed459u},{1u,0x40000000u,0x3fd91473u},{0u,0xc0000000u,0x3fef7febu},{1u,0x20000000u,0x3fdaacaeu},{0u,0x40000000u,0x3ff015bfu},{1u,0x60000000u,0x3fdc73b7u},{0u,0xa0000000u,0x3ff06b88u},{1u,0x40000000u,0x3fde70ddu},{0u,0x00000000u,0x3ff0c152u},{1u,0x40000000u,0x3fe05676u},{0u,0x60000000u,0x3ff1171bu},{1u,0x20000000u,0x3fe19948u},{0u,0xc0000000u,0x3ff16ce4u},{1u,0xc0000000u,0x3fe30769u},{0u,0x20000000u,0x3ff1c2aeu},{1u,0xe0000000u,0x3fe4a8e3u},{0u,0x80000000u,0x3ff21877u},{1u,0x00000000u,0x3fe687b5u},{0u,0xe0000000u,0x3ff26e40u},{1u,0x00000000u,0x3fe8b06bu},{0u,0x40000000u,0x3ff2c40au},{1u,0xa0000000u,0x3feb32f6u},{0u,0xa0000000u,0x3ff319d3u},{1u,0x40000000u,0x3fee23d6u},{0u,0x00000000u,0x3ff36f9du},{1u,0x40000000u,0x3ff0ceddu},{0u,0x60000000u,0x3ff3c566u},{1u,0x40000000u,0x3ff2e1f6u},{0u,0xc0000000u,0x3ff41b2fu},{1u,0x20000000u,0x3ff562edu},{0u,0x20000000u,0x3ff470f9u},{1u,0xa0000000u,0x3ff8723cu},{0u,0x80000000u,0x3ff4c6c2u},{1u,0x80000000u,0x3ffc3d53u},{0u,0xe0000000u,0x3ff51c8bu},{1u,0x60000000u,0x400082a9u},{0u,0x40000000u,0x3ff57255u},{1u,0x80000000u,0x40039520u},{0u,0xa0000000u,0x3ff5c81eu},{1u,0x20000000u,0x40079f3bu},{0u,0x00000000u,0x3ff61de8u},{1u,0x60000000u,0x400d14f5u},{0u,0x60000000u,0x3ff673b1u},{1u,0x60000000u,0x40125b8cu},{0u,0xc0000000u,0x3ff6c97au},{1u,0xe0000000u,0x4017ecb9u},{0u,0x20000000u,0x3ff71f44u},{1u,0x00000000u,0x4020404du},{0u,0x80000000u,0x3ff7750du},{1u,0x40000000u,0x40275d37u},{0u,0xe0000000u,0x3ff7cad6u},{1u,0xa0000000u,0x40323ab2u},{0u,0x40000000u,0x3ff820a0u},{1u,0xc0000000u,0x40402ff6u},{0u,0xa0000000u,0x3ff87669u},{1u,0x20000000u,0x405232a0u},{0u,0x00000000u,0x3ff8cc33u},{1u,0xe0000000u,0x407230cdu},{1u,0xa0000000u,0x41730507u}};
 void*functions[]={GetProcAddress(crt,"_CItan"),GetProcAddress(crt,"_CIsqrt")};if(!functions[0]||!functions[1])ExitProcess(103);
 for(unsigned i=0;i<sizeof inputs/sizeof *inputs;i++){
  union{double d;unsigned u[2];}v;v.u[0]=inputs[i][1];v.u[1]=inputs[i][2];unsigned r[20]={0};probe_trig(functions[inputs[i][0]],v.d,r);
  if((r[0]>>11&7)!=6||(r[7]>>11&7)!=6||r[1]!=0x27f||r[8]!=0x27f||r[2]!=r[3]||r[10]!=0x3f800000)ExitProcess(104);
  char k[48];key(k,"projection_kind_",i);hex(k,inputs[i][0]);key(k,"projection_input_lo_",i);hex(k,v.u[0]);key(k,"projection_input_hi_",i);hex(k,v.u[1]);
  key(k,"projection_float_",i);hex(k,r[9]);key(k,"projection_double_lo_",i);hex(k,r[17]);key(k,"projection_double_hi_",i);hex(k,r[18]);key(k,"projection_extended_lo_",i);hex(k,r[14]);key(k,"projection_extended_hi_",i);hex(k,r[15]);key(k,"projection_extended_se_",i);hex(k,r[16]&65535);
 }hex("projection_cases",sizeof inputs/sizeof *inputs);}

 hex("trig_cases",48);
}
