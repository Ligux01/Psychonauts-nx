/* Same data-driven policy as the original-x86 oracle, emitted by d3d9_caps.py. */
static int cpp_d3d9_caps_call(uint32_t site,uint32_t ret,uint32_t token){
 /* Startup and Graphics Settings query the same single virtual display mode. */
 if (token == 0xfd170018u || token == 0xfd17001cu) {
  const uint32_t sp = g_esp;
  const uint32_t slot = (token & 0xffffu) / 4u;
  const uint32_t arity = slot == 6 ? 3 : 5;
  if (ret != site + 2 || !process_access(sp - 4, 4 + arity * 4, 3)) lock_stop_at(9, site);
  const int n = cpp_di_owner(MEM32(sp));
  if (n < 0 || cpp_di_issued[n].kind != 7 || cpp_di_issued[n].object != MEM32(sp) ||
      !process_access(cpp_di_issued[n].vtable + slot * 4, 4, 1) ||
      MEM32(cpp_di_issued[n].vtable + slot * 4) != token ||
      MEM32(sp + 4) != 0 || MEM32(sp + 8) != 22) lock_stop_at(9, site);
  if (slot == 6) {
   cpp_di_return(ret, token, arity, 1);
   return 1;
  }
  const uint32_t out = MEM32(sp + 16);
  if (MEM32(sp + 12) || !process_access(out, 16, 3)) lock_stop_at(9, site);
  static const uint32_t mode[4] = {CPP_D3D9_MODE_WORDS};
  memcpy((void *)XBOX_PTR(out), mode, sizeof mode);
  cpp_di_return(ret, token, arity, 0);
  return 1;
 }
 if(site==0x67d634||site==0x67d691){
  uint32_t sp=g_esp;if(ret!=site+2||token!=0xfd17002cu||!process_access(sp-4,32,3))lock_stop_at(9,site);
  int n=cpp_di_owner(MEM32(sp));
  if(n<0||cpp_di_issued[n].kind!=7||!process_access(cpp_di_issued[n].vtable+44,4,1)||MEM32(cpp_di_issued[n].vtable+44)!=token||MEM32(sp+4)||MEM32(sp+8)!=1||MEM32(sp+12)!=21||MEM32(sp+16)>1||MEM32(sp+20)<2||MEM32(sp+20)>4||MEM32(sp+24))lock_stop_at(9,site);
  cpp_di_return(ret,token,7,0x8876086au);return 1;
 }
 if(site!=0x67d435)return 0;
 uint32_t sp=g_esp;if(ret!=site+2||token!=0xfd170038u||!process_access(sp-4,20,3))lock_stop_at(9,site);
 int n=cpp_di_owner(MEM32(sp));uint32_t out=MEM32(sp+12);
 if(n<0||cpp_di_issued[n].kind!=7||MEM32(sp+4)||MEM32(sp+8)!=1||!process_access(out,304,3)||!process_access(cpp_di_issued[n].vtable+56,4,1)||MEM32(cpp_di_issued[n].vtable+56)!=token)lock_stop_at(9,site);
 static const uint32_t caps[76]={CPP_D3D9_CAPS_WORDS};memcpy((void*)XBOX_PTR(out),caps,304);cpp_di_return(ret,token,4,0);return 1;
}
