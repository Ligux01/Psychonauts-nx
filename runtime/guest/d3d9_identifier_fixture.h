/* User-approved synthetic identity; no hardware/mode/capability reporting. */
static int cpp_d3d9_identifier_call(uint32_t site,uint32_t ret,uint32_t token){
 if(site!=0x67d3b0)return 0;uint32_t sp=g_esp;
 if(ret!=site+2||token!=0xfd170014u||!process_access(sp-4,20,3))lock_stop_at(9,site);
 int n=cpp_di_owner(MEM32(sp));uint32_t out=MEM32(sp+12);
 if(n<0||cpp_di_issued[n].kind!=7||!process_access(cpp_di_issued[n].vtable+20,4,1)||MEM32(cpp_di_issued[n].vtable+20)!=token||MEM32(sp+8)||!process_access(out,1100,3))lock_stop_at(9,site);
 if(MEM32(sp+4)==0xffffffffu){cpp_di_return(ret,token,4,0x8876086cu);return 1;}
 if(MEM32(sp+4))lock_stop_at(9,site);
 memset((void*)XBOX_PTR(out),0,1100);strcpy((char*)XBOX_PTR(out),"psychonauts-nx-d3d9");strcpy((char*)XBOX_PTR(out+512),"Psychonauts-NX SDL/OpenGL compatibility adapter");strcpy((char*)XBOX_PTR(out+1024),"PSYNX0");
 static const unsigned char guid[16]={0x81,0x34,0x4e,0xd4,0x47,0x36,0xc5,0x50,0x8b,0xd0,0x87,0x6f,0x46,0x8f,0x8a,0x67};
 memcpy((void*)XBOX_PTR(out+1080),guid,16);cpp_di_return(ret,token,4,0);return 1;
}
