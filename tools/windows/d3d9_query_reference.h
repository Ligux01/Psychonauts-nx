/* Native x86 capability/lifetime capture. No rendering or hardware IDs. */
static void capture_queries(IDirect3DDevice9 *d){
 hex("query_vtable_bytes",sizeof(IDirect3DQuery9Vtbl));
 hex("query_probe_hr",IDirect3DDevice9_CreateQuery(d,D3DQUERYTYPE_OCCLUSION,0));
 unsigned types[]={0,0xffffffff};const char*keys[]={"query_type0_hr","query_invalid_hr"};const char*outs[]={"query_type0_out","query_invalid_out"};
 for(unsigned i=0;i<2;i++){IDirect3DQuery9*q=(void*)0x12345678;hex(keys[i],IDirect3DDevice9_CreateQuery(d,types[i],&q));hex(outs[i],(unsigned)(ULONG_PTR)q);}
 hex("query_parent_before",IDirect3DDevice9_AddRef(d));IDirect3DDevice9_Release(d);
 IDirect3DQuery9*q=0;hex("query_create_hr",IDirect3DDevice9_CreateQuery(d,D3DQUERYTYPE_OCCLUSION,&q));hex("query_nonnull",q!=0);
 if(!q)return;
 hex("query_parent_during",IDirect3DDevice9_AddRef(d));IDirect3DDevice9_Release(d);
 static const GUID qi={0xd9771460,0xa695,0x4f26,{0xbb,0xd3,0x27,0xb8,0x40,0xb5,0x41,0xcc}};
 void*p=0;hex("query_qi_hr",IDirect3DQuery9_QueryInterface(q,&qi,&p));hex("query_qi_identity",p==q);if(p)IDirect3DQuery9_Release((IDirect3DQuery9*)p);
 p=0;hex("query_unknown_hr",IDirect3DQuery9_QueryInterface(q,&unknown,&p));hex("query_unknown_identity",p==q);if(p)IDirect3DQuery9_Release((IDirect3DQuery9*)p);
 p=(void*)0x12345678;hex("query_nointerface_hr",IDirect3DQuery9_QueryInterface(q,&zero,&p));hex("query_nointerface_out",(unsigned)(ULONG_PTR)p);
 hex("query_addref",IDirect3DQuery9_AddRef(q));hex("query_release_extra",IDirect3DQuery9_Release(q));
 IDirect3DDevice9*parent=0;hex("query_getdevice_hr",IDirect3DQuery9_GetDevice(q,&parent));hex("query_parent_identity",parent==d);if(parent)IDirect3DDevice9_Release(parent);
 hex("query_type",IDirect3DQuery9_GetType(q));hex("query_size",IDirect3DQuery9_GetDataSize(q));
 hex("query_final_release",IDirect3DQuery9_Release(q));
}
