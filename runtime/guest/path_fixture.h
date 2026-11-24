/* Checked ASCII VC90 _splitpath. No host filesystem or path normalization. */
static uint32_t cpp_splitpath(const uint32_t args[5]) {
 const unsigned char *raw=(const unsigned char *)cpp_checked_string(args[0],260);
 size_t n=strlen((const char *)raw),drive=(n>=2 && raw[1]==':')?2:0,cut=drive,dot=n;
 for(size_t k=0;k<n;k++)if(raw[k]>=128)lock_stop_at(8,process_crt_target);
 for(size_t k=drive;k<n;k++){if(raw[k]=='/' || raw[k]=='\\'){cut=k+1;dot=n;}else if(raw[k]=='.')dot=k;}
 size_t starts[4]={0,drive,cut,dot},lengths[4]={drive,cut-drive,(dot<n?dot:n)-cut,dot<n?n-dot:0};
 uint32_t lo[5]={args[0]},sizes[5]={(uint32_t)n+1};unsigned spans=1;
 for(unsigned k=0;k<4;k++)if(args[k+1]){
  if(lengths[k]>255 || !process_access(args[k+1],(uint32_t)lengths[k]+1,3))lock_stop_at(8,process_crt_target);
  for(unsigned j=0;j<spans;j++)if((uint64_t)args[k+1]<(uint64_t)lo[j]+sizes[j] && (uint64_t)lo[j]<(uint64_t)args[k+1]+lengths[k]+1)lock_stop_at(8,process_crt_target);
  lo[spans]=args[k+1];sizes[spans++]=(uint32_t)lengths[k]+1;
 }
 for(unsigned k=0;k<4;k++)if(args[k+1]){memcpy((void *)XBOX_PTR(args[k+1]),raw+starts[k],lengths[k]);MEM8(args[k+1]+lengths[k])=0;}
 return 0; /* Captured EAX for VC90's void ABI. LastError and errno untouched. */
}

/* Initial VC90 C locale; any locale-changing import still fails closed. */
static uint32_t cpp_tolower(uint32_t value) {
 if(value>255 && value!=0xffffffffu)lock_stop_at(8,process_crt_target);
 return value>=65 && value<=90?value+32:value;
}
