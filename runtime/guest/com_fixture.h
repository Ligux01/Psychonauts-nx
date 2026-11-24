/* Guest-thread COM apartments; native thread COM/TLS is never consulted. */
static struct {uint32_t tib,mode,count;} cpp_com_threads[16];
static uint32_t cpp_com_initialize(uint32_t tib,unsigned mode) {
    if(!tib || (mode!=0 && mode!=2))lock_stop_at(8,process_crt_target);
    unsigned free_slot=16;
    for(unsigned n=0;n<16;n++){
        if(cpp_com_threads[n].count && cpp_com_threads[n].tib==tib){
            if(cpp_com_threads[n].mode!=mode)return 0x80010106u;
            if(cpp_com_threads[n].count==UINT32_MAX)lock_stop_at(8,process_crt_target);
            ++cpp_com_threads[n].count;return 1;
        }
        if(!cpp_com_threads[n].count && free_slot==16)free_slot=n;
    }
    if(free_slot==16)lock_stop_at(8,process_crt_target);
    cpp_com_threads[free_slot].tib=tib;cpp_com_threads[free_slot].mode=mode;cpp_com_threads[free_slot].count=1;return 0;
}
static void cpp_com_uninitialize(uint32_t tib) {
    for(unsigned n=0;n<16;n++)if(cpp_com_threads[n].tib==tib && cpp_com_threads[n].count){--cpp_com_threads[n].count;return;}
}

static uint32_t cpp_com_activate(uint32_t sp) {
    static const unsigned char clsid[16]={0x71,0x80,0x5b,0xa6,0xfe,0x3b,0x13,0x42,0x9a,0x5b,0x49,0x1d,0xa4,0x46,0x1c,0xa7};
    unsigned initialized=0;for(unsigned i=0;i<16;i++)if(cpp_com_threads[i].tib==g_fs_base && cpp_com_threads[i].count && cpp_com_threads[i].mode==2)initialized=1;
    uint32_t c=MEM32(sp+4),iid=MEM32(sp+16),out=MEM32(sp+20);
    if(!initialized || MEM32(sp+8) || MEM32(sp+12)!=1 || !process_access(c,16,1) ||
       !process_access(iid,16,1)||!process_access(out,4,3)||memcmp((const void *)XBOX_PTR(c),clsid,16)||
       memcmp((const void *)XBOX_PTR(iid),cpp_dxdiag_iid,16))lock_stop_at(8,process_crt_target);
    MEM32(out)=cpp_di_issue(4);return 0;
}
