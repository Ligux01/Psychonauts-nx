/* Only the services reached by the original first initializer's normal path.
 * Guest mode/data allocation and FP mapping follow SH2 msvcrt.c/rt_core.c.
 * Optional services and the latent indirect site are checked stop boundaries. */
static uint32_t first_service_events[8][8],first_service_count;
static void first_service(void) {
    uint32_t token=process_crt_target,argc=0,expected=0,result=0;
    if(token==0xfe000100u){argc=1;expected=0x6ed72au;}
    else if(token==0xfe000110u){argc=1;expected=0x6ed732u;}
    else if(token==0xfe000120u)expected=0x6ed744u;
    else if(token==0xfe000130u)expected=0x6ed752u;
    else if(token==0xfe000160u){argc=3;expected=0x6ede29u;}
    else {lock_stop_at(8,token);return;}
    if(first_service_count==8 || !process_access(g_esp,4+4*argc,1))exit(91);
    uint32_t sp=g_esp,ret=MEM32(sp),*e=first_service_events[first_service_count++];
    if(ret!=expected)exit(96);
    e[0]=token;e[1]=sp;e[2]=ret;
    for(uint32_t j=0;j<argc;j++)e[3+j]=MEM32(sp+4+4*j);
    const char *frontier=getenv("PSYCHONAUTS_INIT_STOP_TOKEN");
    if(frontier && token==(uint32_t)strtoul(frontier,NULL,0))lock_stop_at(8,token);
    switch(token) {
    case 0xfe000100u:
        if(e[3]!=2)exit(96);
        MEM32(PROCESS_CRT+12)=e[3];break; /* void: selected EAX clobber = 0 */
    case 0xfe000110u:
        result=e[3]^MEM32(PROCESS_CRT+16);break; /* reversible per-process opaque encoding */
    case 0xfe000120u:result=PROCESS_CRT;break;
    case 0xfe000130u:result=PROCESS_CRT+4;break;
    case 0xfe000160u: {
        /* Only this executed profile: nullable output, _PC_53, _MCW_PC. */
        if(e[3] || e[4]!=0x10000u || e[5]!=0x30000u)exit(99);
        uint32_t portable=(MEM32(PROCESS_CRT+20)&~0x30000u)|0x10000u;
        MEM32(PROCESS_CRT+20)=portable;
        static const uint16_t pc[4]={0x300,0x200,0x000,0x300};
        g_fp_control_word=(g_fp_control_word&~0xf00u)|pc[(portable>>16)&3]|((portable&0x300u)<<2);
        break;
    }
    default:exit(99);
    }
    g_eax=result;g_esp=sp+4; /* cdecl leaves arguments for original caller */
    e[6]=result;e[7]=g_esp;
}
