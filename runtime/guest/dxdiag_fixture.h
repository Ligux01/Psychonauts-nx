/* Explicit compatibility-ABI metadata only; no graphics or hardware claims. */
static unsigned cpp_dxdiag_initialized[CPP_DI_LIMIT];
static int cpp_dx_name(uint32_t a,const char *name){
 for(unsigned i=0;i<64;i++){if(!process_access(a+2*i,2,1))return 0;uint16_t value=MEM16(a+2*i);if(value!=(unsigned char)name[i])return 0;if(!value)return 1;}return 0;
}
static int cpp_dxdiag_call(uint32_t site,uint32_t ret,uint32_t token){
    static const uint32_t calls[][4]={CPP_DXDIAG_CALLS};const uint32_t *call=NULL;
    for(unsigned i=0;i<sizeof calls/sizeof *calls;i++)if(calls[i][0]==site){call=calls[i];break;}
    if(!call)return 0;unsigned arity=call[1],slot=call[2],kind=call[3];
    uint32_t sp=g_esp;if(ret!=site+2 || !process_access(sp,4*arity,1) || !process_access(sp-4,4,3))lock_stop_at(9,site);
    uint32_t obj=MEM32(sp),params=MEM32(sp+4);int n=cpp_di_owner(obj);
    if(n<0 || cpp_di_issued[n].kind!=kind || token!=0xfd100000u+kind*0x10000u+4*slot || MEM32(cpp_di_issued[n].vtable+4*slot)!=token)lock_stop_at(9,site);
    if(slot==4){if(!process_access(params,4,3))lock_stop_at(9,site);if(!cpp_dxdiag_initialized[n]){cpp_di_return(ret,token,2,0x800401f0u);return 1;}MEM32(params)=cpp_di_issue(5);cpp_dxdiag_initialized[cpp_di_count-1]=1;cpp_di_return(ret,token,2,0);return 1;}
    if(slot==5){uint32_t out=MEM32(sp+8);if(!cpp_dxdiag_initialized[n] || !process_access(out,4,3) || !cpp_dx_name(params,"DxDiag_SystemInfo"))lock_stop_at(9,site);MEM32(out)=cpp_di_issue(6);cpp_dxdiag_initialized[cpp_di_count-1]=1;cpp_di_return(ret,token,3,0);return 1;}
    if(slot==8){uint32_t out=MEM32(sp+8);if(!cpp_dxdiag_initialized[n] || !process_access(out,16,3) || MEM16(out) || (!cpp_dx_name(params,"dwDirectXVersionMajor")&&!cpp_dx_name(params,"dwDirectXVersionMinor")&&!cpp_dx_name(params,"szDirectXVersionLetter")))lock_stop_at(9,site);uint32_t bstr=cpp_dx_name(params,"szDirectXVersionLetter")?cpp_ole_bstr_c():0;memset((void*)XBOX_PTR(out),0,16);if(bstr){MEM16(out)=8;MEM32(out+8)=bstr;}else{MEM16(out)=19;MEM32(out+8)=cpp_dx_name(params,"dwDirectXVersionMajor")?9:0;}cpp_di_return(ret,token,3,0);return 1;}
    if(!process_access(params,16,1))lock_stop_at(9,site);
    uint32_t result=0;
    if(MEM32(params)!=16 || MEM32(params+4)!=111)result=0x80070057u;
    else if(MEM32(params+8) || MEM32(params+12))lock_stop_at(9,site);
    else cpp_dxdiag_initialized[n]=1;
    cpp_di_return(ret,token,2,result);return 1;
}
