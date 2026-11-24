static struct {uint32_t pointer,raw,bytes,live;} cpp_ole_strings[64];
static unsigned cpp_ole_string_count;
static uint32_t cpp_ole_bstr_c(void){
 if(cpp_ole_string_count==64)lock_stop_at(8,process_crt_target);
 uint32_t raw=galloc(8);if(!raw)lock_stop_at(8,process_crt_target);MEM32(raw)=2;MEM16(raw+4)='c';MEM16(raw+6)=0;
 cpp_ole_strings[cpp_ole_string_count].pointer=raw+4;cpp_ole_strings[cpp_ole_string_count].raw=raw;cpp_ole_strings[cpp_ole_string_count].bytes=2;cpp_ole_strings[cpp_ole_string_count++].live=1;return raw+4;
}
static int cpp_ole_bstr_index(uint32_t a){for(unsigned n=0;n<cpp_ole_string_count;n++)if(cpp_ole_strings[n].pointer==a && cpp_ole_strings[n].live && process_access(a-4,cpp_ole_strings[n].bytes+6,1) && MEM32(a-4)==cpp_ole_strings[n].bytes)return (int)n;return -1;}
static void cpp_ole_variant_init(uint32_t address){if(!process_access(address,16,3))lock_stop_at(8,process_crt_target);memset((void*)XBOX_PTR(address),0,16);}

static uint32_t cpp_ole_variant_clear(uint32_t a){if(!process_access(a,16,3) || (MEM16(a)!=0 && MEM16(a)!=19 && MEM16(a)!=8))lock_stop_at(8,process_crt_target);if(MEM16(a)==8 && MEM32(a+8)){int n=cpp_ole_bstr_index(MEM32(a+8));if(n<0)lock_stop_at(8,process_crt_target);gfree(cpp_ole_strings[n].raw);cpp_ole_strings[n].live=0;}MEM16(a)=0;return 0;}

static uint32_t cpp_ole_ascii_conversion(uint32_t sp){
 uint32_t source=MEM32(sp+12),out=MEM32(sp+20),capacity=MEM32(sp+24);unsigned n;
 if(MEM32(sp+4)||MEM32(sp+8)||MEM32(sp+16)!=0xffffffffu||!capacity||MEM32(sp+28)||MEM32(sp+32))lock_stop_at(8,process_crt_target);
 for(n=0;n<64;n++){if(!process_access(source+2*n,2,1)||MEM16(source+2*n)>127)lock_stop_at(8,process_crt_target);if(!MEM16(source+2*n))break;}
 if(n==64||capacity<n+1||!process_access(out,capacity,2))lock_stop_at(8,process_crt_target);
 for(unsigned i=0;i<=n;i++)MEM8(out+i)=(uint8_t)MEM16(source+2*i);return n+1;
}
