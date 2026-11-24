static void dxdiag_before_init(IDxDiagProvider *p){IDxDiagContainer *root=(IDxDiagContainer*)0x12345678;hex("root_before_init",IDxDiagProvider_GetRootContainer(p,&root));hex("root_before_init_null",root==0);}
static void variant_words(const char *key,VARIANT *v){char label[80];unsigned n=0;while(key[n]){label[n]=key[n];n++;}label[n++]='_';label[n+1]=0;for(unsigned i=0;i<4;i++){label[n]='0'+i;hex(label,((DWORD*)v)[i]);}}
static void dxdiag_reference(IDxDiagProvider *p){
 DXDIAG_INIT_PARAMS init={16,111,FALSE,0};hex("initialize_repeat",IDxDiagProvider_Initialize(p,&init));init.dwDxDiagHeaderVersion=110;hex("initialize_bad_header",IDxDiagProvider_Initialize(p,&init));init.dwDxDiagHeaderVersion=111;init.dwSize=12;hex("initialize_bad_size",IDxDiagProvider_Initialize(p,&init));init.dwSize=16;
 char converted[10];memset(converted,0xa5,10);hex("ascii_conversion",WideCharToMultiByte(0,0,L"c",-1,converted,10,0,0));hex("ascii_conversion_first",(unsigned char)converted[0]);hex("ascii_conversion_terminator",(unsigned char)converted[1]);hex("ascii_conversion_tail",(unsigned char)converted[2]);
 hex("null_string_length",SysStringLen(0));IDxDiagContainer *root=0,*again=0,*sys=0,*sys2=0;hex("root",IDxDiagProvider_GetRootContainer(p,&root));hex("root_repeat",IDxDiagProvider_GetRootContainer(p,&again));hex("root_same",root==again);if(again)IDxDiagContainer_Release(again);
 if(!root)return;hex("root_addref",IDxDiagContainer_AddRef(root));hex("root_release_extra",IDxDiagContainer_Release(root));hex("system",IDxDiagContainer_GetChildContainer(root,L"DxDiag_SystemInfo",&sys));hex("system_repeat",IDxDiagContainer_GetChildContainer(root,L"DxDiag_SystemInfo",&sys2));hex("system_same",sys==sys2);if(sys2)IDxDiagContainer_Release(sys2);
 if(sys){hex("system_addref",IDxDiagContainer_AddRef(sys));hex("system_release_extra",IDxDiagContainer_Release(sys));VARIANT v;memset(&v,0xa5,16);VariantInit(&v);variant_words("variant_init",&v);
 hex("major",IDxDiagContainer_GetProp(sys,L"dwDirectXVersionMajor",&v));variant_words("major_variant",&v);hex("major_clear",VariantClear(&v));variant_words("cleared",&v);
 hex("minor",IDxDiagContainer_GetProp(sys,L"dwDirectXVersionMinor",&v));variant_words("minor_variant",&v);VariantClear(&v);
 hex("letter",IDxDiagContainer_GetProp(sys,L"szDirectXVersionLetter",&v));hex("letter_vt",V_VT(&v));if(V_VT(&v)==VT_BSTR){hex("letter_chars",SysStringLen(V_BSTR(&v)));hex("letter_bytes",*(DWORD*)((BYTE*)V_BSTR(&v)-4));hex("letter_first",V_BSTR(&v)[0]);}hex("letter_clear",VariantClear(&v));variant_words("letter_cleared",&v);
 hex("missing",IDxDiagContainer_GetProp(sys,L"Phase30_missing",&v));variant_words("missing_variant",&v);IDxDiagContainer_Release(sys);}
 IDxDiagContainer_Release(root);
}
