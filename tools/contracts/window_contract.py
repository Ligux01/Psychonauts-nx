"""Bounded original WNDCLASS callback provenance and creation contract."""
import struct
from pathlib import Path
from tools.contracts import guest_process as P;from tools.contracts import initializer_spec as J;from tools.contracts import startup_spec as K
PROFILE="creation-v1"
WIRE_WORDS=56
def provenance(functions):
    import pefile,capstone as C
    from tools.validation import validate_real_function as R
    pe=pefile.PE(data=R.verify_input());md=C.Cs(C.CS_ARCH_X86,C.CS_MODE_32);md.detail=True
    slots={i.address for d in pe.DIRECTORY_ENTRY_IMPORT if d.dll.lower()==b"user32.dll"
           for i in d.imports if i.name==b"RegisterClassExA"}
    results=[]
    def store(i,offset,value=None):
        return i.mnemonic=="mov" and len(i.operands)==2 and i.operands[0].type==C.x86.X86_OP_MEM and i.operands[0].mem.base==C.x86.X86_REG_EBP and not i.operands[0].mem.index and i.operands[0].mem.disp==offset and i.operands[0].size==4 and i.operands[1].type==C.x86.X86_OP_IMM and(value is None or i.operands[1].imm==value)
    try:
        for f in functions:
            ins=list(md.disasm(pe.get_data(f["address"]-0x400000,f["size"]),f["address"]))
            for n,i in enumerate(ins):
                if not(i.mnemonic=="call" and i.operands[0].type==C.x86.X86_OP_MEM and not i.operands[0].mem.base and i.operands[0].mem.disp in slots)or n<2:continue
                lea,push=ins[n-2:n]
                if not(lea.mnemonic=="lea"and lea.operands[0].type==C.x86.X86_OP_REG and lea.operands[1].type==C.x86.X86_OP_MEM and lea.operands[1].mem.base==C.x86.X86_REG_EBP and not lea.operands[1].mem.index and push.mnemonic=="push"and push.operands[0].type==C.x86.X86_OP_REG and push.operands[0].reg==lea.operands[0].reg):continue
                base=lea.operands[1].mem.disp
                cb=[j for j in ins[:n-2]if store(j,base+8)]
                if len(cb)!=1 or not any(store(j,base,48)for j in ins[:n-2]):raise ValueError("Unproved WNDCLASSEXA callback layout")
                target=cb[0].operands[1].imm&0xffffffff
                results.append(dict(owner=f["address"],store=cb[0].address,register_site=i.address,target=target))
    finally:pe.close()
    if len(results)!=1:raise ValueError("Window profile requires exactly one proven class callback")
    return results[0]
def initialize(adapter,memory,case):
    m=bytearray(memory);p=adapter.process()
    bounds=case.get("desktop_bounds",[0,0,1280,720])
    for i,value in enumerate([0x44534b31,*bounds]):P.write32(p,m,J.CRT+0xb00+4*i,value)
    # Explicit virtual Windows frame/input policy. Reserved MINMAXINFO fields
    # are owned initialized zeros; they are not inferred native undefined state.
    minmax=case.get("window_minmax",[0,0,bounds[2]+16,bounds[3]+16,0xfffffff8,0xfffffff8,136,39,bounds[2]+20,bounds[3]+20])
    if len(minmax)!=10 or any(type(x)is not int or not 0<=x<=0xffffffff for x in minmax):raise ValueError("Invalid explicit MINMAXINFO input")
    for i,value in enumerate([0x57494e31,8,31,8,8,*minmax]):P.write32(p,m,J.CRT+0xd00+4*i,value)
    P.write32(p,m,K.TIB+0x20,case.get("window_process_id",0x2100))
    P.write32(p,m,K.TIB+0x24,case.get("window_thread_id",0x2101))
    if not P.read32(p,m,K.TIB+0x20)or not P.read32(p,m,K.TIB+0x24):raise ValueError("Window owner requires nonzero guest IDs")
    return bytes(m)

def extend(adapter,ref,u,ids,p):
    from unicorn import x86_const as X
    from tools.contracts import initterm_oracle as O
    from tools.graphics.window_host import Client
    from tools.contracts.dinput_contract import CALLS as DINPUT_CALLS
    old_code,old_snapshot=ref.code_hook,ref.snapshot
    ref.file_handles=[];ref.file_totals=[0]*8;ref.file_events=[]
    ref.window_wire=[0]*WIRE_WORDS;ref.window_client=None;ref.window_pending=False
    imports={int(i["token"],16):n for n,i in adapter.imports.items()}
    def words(address,count):return list(struct.unpack("<"+"I"*count,u.mem_read(address,count*4)))
    def put(address,values):u.mem_write(address,struct.pack("<"+"I"*len(values),*(x&0xffffffff for x in values)))
    def text(address,limit=240):
        data=bytearray()
        for n in range(limit):
            if not P.accessible(p["regions"],address+n,1,P.R):raise ValueError("window_string_pointer")
            b=u.mem_read(address+n,1)[0]
            if not b:return bytes(data)
            data.append(b)
        raise ValueError("window_string_capacity")
    def message():
        n=ref.window_wire[2]
        if n==4:
            ref.window_wire[1]=1
            row,sp,ret=ref.window_outer
            ref.window_client.request(2)
            row[6:8]=[0x10001,sp+52]
            u.reg_write(ids[0],0x10001);u.reg_write(ids[4],sp+52);u.reg_write(X.UC_X86_REG_EIP,ret)
            ref.window_pending=False;return
        msg=(0x24,0x81,0x83,1)[n]
        lp=J.CRT+({0x24:0xc40,0x81:0xc00,0x83:0xc80,1:0xc00}[msg])
        sp=ref.window_outer[1];r=ref.registers()
        ref.window_saved=r[:]
        row=[msg,0,lp,sp-20,O.CALLBACK_RETURN,r[3],r[5],r[6],r[7],0,0,0]
        ref.window_wire[8+12*n:20+12*n]=row;ref.window_wire[2]+=1
        if not P.accessible(p["regions"],sp-20,20,P.R|P.W):raise ValueError("window_callback_stack")
        put(sp-16,[0x10001,msg,0,lp])
        u.reg_write(ids[0],adapter.plan["window_callback"]["target"]);u.reg_write(ids[4],sp-16)
        u.reg_write(X.UC_X86_REG_EIP,O.CALL)
        ref.window_pending=True
    def code(s,a):
        if a==O.CALLBACK_RETURN and ref.window_pending:
            n=ref.window_wire[3];r=ref.registers();saved=ref.window_saved
            if r[4]!=ref.window_outer[1]or any(r[i]!=saved[i]for i in (3,5,6,7)):
                ref.fault("window_callback_nonvolatile_or_cleanup");return True
            base=8+12*n;ref.window_wire[base+9:base+12]=[r[4],r[0],1];ref.window_wire[3]+=1
            if(n==1 and not r[0])or(n==3 and r[0]==0xffffffff):
                ref.fault("unsupported_creation_failure_cleanup");return True
            message();return True
        return old_code(a)
    from types import MethodType
    ref.code_hook=MethodType(code,ref)
    def frontier(a,finish):
        if adapter.d3d9_services and a in getattr(adapter,'com_indirect_sites',{}):
            from tools.graphics.d3d9_contract import METHODS
            reg,size=adapter.com_indirect_sites[a];token=u.reg_read(ids[reg]);slot=(token&0xffff)//4
            if adapter.plan.get('expanded_startup') is True and(token in(0xfd18016c,0xfd1801a8)or token&0xffff0000 in(0xfd210000,0xfd220000)):
                from tools.graphics.d3d9_guest_shader import create as create_shader,method as shader_method
                sp=u.reg_read(ids[4]);factory=token in(0xfd18016c,0xfd1801a8);arity=3 if factory or slot in(0,4) else 1;args=words(sp,arity)
                reader=lambda address,n:bytes(u.mem_read(address,n));writer=lambda address,data:u.mem_write(address,data);checker=lambda address,n,flags:P.accessible(p['regions'],address,n,flags)
                try:result=create_shader(ref.dinput,args,token,reader,writer,checker,ref.guest_allocate,ref.window_client)if factory else shader_method(ref.dinput,args,token,reader,writer,checker)
                except ValueError as error:ref.dinput_fault=str(error);finish(9,a);return True
                ret=a+size;put(sp-4,[ret]);ref.cpp_services.append([token,sp-4,ret,*(args+[0]*3)[:3],result,sp+4*arity]);u.reg_write(ids[0],result);u.reg_write(ids[4],sp+4*arity);u.reg_write(X.UC_X86_REG_EIP,ret);return True
            if adapter.plan.get('expanded_startup') is True and(token==0xfd180158 or token&0xffff0000==0xfd200000):
                from tools.graphics.d3d9_declaration import create as create_declaration,method as declaration_method
                sp=u.reg_read(ids[4]);factory=token==0xfd180158;arity=3 if factory or slot==0 else 1;args=words(sp,arity)
                reader=lambda address,n:bytes(u.mem_read(address,n));writer=lambda address,data:u.mem_write(address,data);checker=lambda address,n,flags:P.accessible(p['regions'],address,n,flags)
                try:result=create_declaration(ref.dinput,args,token,reader,writer,checker,ref.guest_allocate)if factory else declaration_method(ref.dinput,args,token,reader,writer,checker)
                except ValueError as error:ref.dinput_fault=str(error);finish(9,a);return True
                ret=a+size;put(sp-4,[ret]);ref.cpp_services.append([token,sp-4,ret,*(args+[0]*3)[:3],result,sp+4*arity]);u.reg_write(ids[0],result);u.reg_write(ids[4],sp+4*arity);u.reg_write(X.UC_X86_REG_EIP,ret);return True
            if adapter.plan.get('expanded_startup') is True and token&0xffff0000==0xfdf00000:
                from tools.contracts.guest_openal import Silent
                if not hasattr(ref,'openal'):ref.openal=Silent()
                sp=u.reg_read(ids[4]);args=words(sp,3)
                try:result=ref.openal.call(token,args,text,lambda address,n:bytes(u.mem_read(address,n)),lambda address,data:u.mem_write(address,data),lambda address,n,flags:P.accessible(p['regions'],address,n,flags),ref.guest_allocate)
                except ValueError as error:ref.dinput_fault=str(error);finish(9,a);return True
                ret=a+size;put(sp-4,[ret]);ref.cpp_services.append([token,sp-4,ret,args[0],0,0,result,sp]);u.reg_write(ids[0],result);u.reg_write(ids[4],sp);u.reg_write(X.UC_X86_REG_EIP,ret);return True
            if adapter.plan.get('expanded_startup') is True and token&0xffff0000==0xfd230000:
                from tools.graphics.d3dx_constant_table import method as constant_method
                sp=u.reg_read(ids[4]);arity=3 if slot in(0,8) else 2 if slot==5 else 1;args=words(sp,arity)
                try:result=constant_method(ref.dinput,args,token,lambda address,n:bytes(u.mem_read(address,n)),lambda address,data:u.mem_write(address,data),lambda address,n,flags:P.accessible(p['regions'],address,n,flags))
                except ValueError as error:ref.dinput_fault=str(error);finish(9,a);return True
                ret=a+size;put(sp-4,[ret]);ref.cpp_services.append([token,sp-4,ret,*(args+[0]*3)[:3],result,sp+4*arity]);u.reg_write(ids[0],result);u.reg_write(ids[4],sp+4*arity);u.reg_write(X.UC_X86_REG_EIP,ret);return True
            if adapter.plan.get('expanded_startup') is True and token&0xffff0000==0xfd1f0000:
                from tools.graphics.d3dx_buffer import method as d3dx_buffer_method
                sp=u.reg_read(ids[4]);arity=3 if slot==0 else 1;args=words(sp,arity)
                try:result=d3dx_buffer_method(ref.dinput,args,token,lambda address,n:bytes(u.mem_read(address,n)),lambda address,data:u.mem_write(address,data),lambda address,n,flags:P.accessible(p['regions'],address,n,flags))
                except ValueError as error:ref.dinput_fault=str(error);finish(9,a);return True
                ret=a+size;put(sp-4,[ret]);ref.cpp_services.append([token,sp-4,ret,*(args+[0]*3)[:3],result,sp+4*arity]);u.reg_write(ids[0],result);u.reg_write(ids[4],sp+4*arity);u.reg_write(X.UC_X86_REG_EIP,ret);return True
            if adapter.d3d9_device and (token&0xffff0000==0xfd180000 or(adapter.d3d9_queries and token&0xffff0000==0xfd190000) or(adapter.d3d9_textures and token&0xffff0000==0xfd1a0000)or(adapter.d3d9_cubes and token&0xffff0000 in(0xfd1b0000,0xfd1c0000))or(adapter.d3d9_buffers and token&0xffff0000 in(0xfd1d0000,0xfd1e0000))) and token&3==0:
                from tools.graphics.d3d9_device import METHODS as DEVICE_METHODS
                query=token&0xffff0000==0xfd190000
                if query:DEVICE_METHODS=[dict(name=n,arity=a)for n,a in [('QueryInterface',3),('AddRef',1),('Release',1),('GetDevice',2),('GetType',1),('GetDataSize',1),('Issue',2),('GetData',4)]]
                buffer=token&0xffff0000 in(0xfd1d0000,0xfd1e0000)
                surface=token&0xffff0000==0xfd1c0000
                cube=token&0xffff0000==0xfd1b0000
                texture=token&0xffff0000==0xfd1a0000
                if texture:DEVICE_METHODS=[dict(name=n,arity=a)for n,a in [('QueryInterface',3),('AddRef',1),('Release',1),('GetDevice',2),('SetPrivateData',5),('GetPrivateData',4),('FreePrivateData',2),('SetPriority',2),('GetPriority',1),('PreLoad',1),('GetType',1),('SetLOD',2),('GetLOD',1),('GetLevelCount',1),('SetAutoGenFilterType',2),('GetAutoGenFilterType',1),('GenerateMipSubLevels',1),('GetLevelDesc',3),('GetSurfaceLevel',3),('LockRect',5),('UnlockRect',2),('AddDirtyRect',2)]]
                if cube:
                    DEVICE_METHODS=[dict(name=r['name'].replace('GetSurfaceLevel','GetCubeMapSurface'),arity=r['arity']+(1 if i in(18,19,20,21)else 0))for i,r in enumerate([dict(name=n,arity=a)for n,a in [('QueryInterface',3),('AddRef',1),('Release',1),('GetDevice',2),('SetPrivateData',5),('GetPrivateData',4),('FreePrivateData',2),('SetPriority',2),('GetPriority',1),('PreLoad',1),('GetType',1),('SetLOD',2),('GetLOD',1),('GetLevelCount',1),('SetAutoGenFilterType',2),('GetAutoGenFilterType',1),('GenerateMipSubLevels',1),('GetLevelDesc',3),('GetSurfaceLevel',3),('LockRect',5),('UnlockRect',2),('AddDirtyRect',2)]])]
                if surface:DEVICE_METHODS=[dict(name=n,arity=a)for n,a in [('QueryInterface',3),('AddRef',1),('Release',1),('GetDevice',2),('SetPrivateData',5),('GetPrivateData',4),('FreePrivateData',2),('SetPriority',2),('GetPriority',1),('PreLoad',1),('GetType',1),('GetContainer',3),('GetDesc',2),('LockRect',4),('UnlockRect',1),('GetDC',2),('ReleaseDC',2)]]
                if buffer:DEVICE_METHODS=[dict(name=n,arity=a)for n,a in [('QueryInterface',3),('AddRef',1),('Release',1),('GetDevice',2),('SetPrivateData',5),('GetPrivateData',4),('FreePrivateData',2),('SetPriority',2),('GetPriority',1),('PreLoad',1),('GetType',1),('Lock',5),('Unlock',1),('GetDesc',2)]]
                kind='IDirect3DIndexBuffer9'if token&0xffff0000==0xfd1e0000 else'IDirect3DVertexBuffer9'if buffer else'IDirect3DSurface9'if surface else'IDirect3DCubeTexture9'if cube else'IDirect3DTexture9'if texture else'IDirect3DQuery9'if query else'IDirect3DDevice9'
                if slot>=len(DEVICE_METHODS):ref.dinput_fault='Invalid device slot';finish(9,a);return True
                meta=DEVICE_METHODS[slot];arity=meta['arity'];sp=u.reg_read(ids[4])
                if not P.accessible(p['regions'],sp-4,4+4*arity,3):ref.dinput_fault='Invalid device stack';finish(9,a);return True
                args=words(sp,arity)
                try:ref.dinput.validate(args[0],kind,slot,token,lambda address,n:bytes(u.mem_read(address,n)))
                except ValueError as error:ref.dinput_fault=str(error);finish(9,a);return True
                if not hasattr(ref,'device_calls'):ref.device_calls=[]
                row=dict(name=meta['name'],slot=slot,site=hex(a),return_address=hex(a+size),arguments=[hex(x)for x in args],provenance=True,status='blocked')
                if adapter.d3d9_queries:row['interface']=kind
                ref.device_calls.append(row)
                if adapter.d3d9_gamma and not buffer and not surface and not texture and not cube and not query and slot==7:
                    from tools.graphics.d3d9_caps import caps_bytes
                    if not P.accessible(p['regions'],args[1],304,3):ref.dinput_fault='Invalid device caps output';finish(9,a);return True
                    u.mem_write(args[1],caps_bytes(True,adapter.d3d9_shader_profile));row.update(status='implemented',result=0)
                    ref.device_caps_reads=[];base=args[1]
                    import unicorn as U
                    def caps_read(uc,access,address,size,value,data):
                        observation=dict(site=hex(uc.reg_read(X.UC_X86_REG_EIP)),offset=hex(address-base),size=size)
                        if observation not in ref.device_caps_reads:ref.device_caps_reads.append(observation)
                    u.hook_add(U.UC_HOOK_MEM_READ,caps_read,begin=base,end=base+303)
                    ret=a+size;put(sp-4,[ret]);ref.cpp_services.append([token,sp-4,ret,*(args+[0]*3)[:3],0,sp+4*arity]);u.reg_write(ids[0],0);u.reg_write(ids[4],sp+4*arity);u.reg_write(X.UC_X86_REG_EIP,ret);return True
                if adapter.d3d9_gamma and not buffer and not surface and not texture and not cube and not query and slot==21:
                    from tools.graphics.d3d9_gamma import ignore_unsupported
                    from tools.graphics.d3d9_caps import caps_bytes
                    try:ignore_unsupported(ref.dinput,args,token,lambda address,n:bytes(u.mem_read(address,n)),lambda address,n,flags:P.accessible(p['regions'],address,n,flags),caps_bytes(True,adapter.d3d9_shader_profile))
                    except ValueError as error:ref.dinput_fault=str(error);finish(9,a);return True
                    row.update(status='ignored_unsupported_capability',return_type='void',gamma_applied=False)
                    ret=a+size;result=u.reg_read(ids[0]);put(sp-4,[ret]);ref.cpp_services.append([token,sp-4,ret,*args[:3],result,sp+4*arity]);u.reg_write(ids[4],sp+4*arity);u.reg_write(X.UC_X86_REG_EIP,ret);return True
                if adapter.d3d9_textures and not buffer and not surface and not texture and not cube and not query and slot==23:
                    from tools.graphics.d3d9_texture import create as create_texture
                    try:result=create_texture(ref.dinput,args,token,lambda address,n:bytes(u.mem_read(address,n)),lambda address,data:u.mem_write(address,data),lambda address,n,flags:P.accessible(p['regions'],address,n,flags),ref.guest_allocate,ref.window_client,managed=adapter.d3d9_managed_textures,formats=adapter.managed_texture_formats,allow_dxt1=adapter.plan.get("expanded_startup") is True)
                    except ValueError as error:ref.dinput_fault=str(error);finish(9,a);return True
                    row.update(status='implemented',result=result)
                    if result==0:row['output']=hex(words(args[7],1)[0])
                    ret=a+size;put(sp-4,[ret]);ref.cpp_services.append([token,sp-4,ret,*args[:3],result,sp+4*arity]);u.reg_write(ids[0],result);u.reg_write(ids[4],sp+4*arity);u.reg_write(X.UC_X86_REG_EIP,ret);return True
                if adapter.d3d9_buffers and ((not buffer and not surface and not texture and not cube and not query and slot in(26,27))or(buffer and slot in(11,12,13))):
                    from tools.graphics.d3d9_buffer import create as create_buffer,method as buffer_method
                    f=create_buffer if slot in(26,27) else buffer_method
                    try:result=f(ref.dinput,args,token,lambda address,n:bytes(u.mem_read(address,n)),lambda address,data:u.mem_write(address,data),lambda address,n,flags:P.accessible(p['regions'],address,n,flags),*([ref.guest_allocate,ref.window_client]if slot in(26,27) else[ref.window_client]),**({'allow_managed':adapter.plan.get('expanded_startup') is True}if slot in(26,27) else{}))
                    except ValueError as error:ref.dinput_fault=str(error);finish(9,a);return True
                    row.update(status='implemented',result=result)
                    if slot in(26,27) and result==0:row['output']=hex(words(args[5],1)[0])
                    ret=a+size;put(sp-4,[ret]);ref.cpp_services.append([token,sp-4,ret,*(args+[0]*3)[:3],result,sp+4*arity]);u.reg_write(ids[0],result);u.reg_write(ids[4],sp+4*arity);u.reg_write(X.UC_X86_REG_EIP,ret);return True
                if adapter.d3d9_cubes and ((not buffer and not surface and not cube and not texture and not query and slot==25)or(cube and slot in(13,17,18,19,20))):
                    from tools.graphics.d3d9_cube import create as create_cube,method as cube_method
                    f=create_cube if slot==25 else cube_method
                    try:result=f(ref.dinput,args,token,lambda address,n:bytes(u.mem_read(address,n)),lambda address,data:u.mem_write(address,data),lambda address,n,flags:P.accessible(p['regions'],address,n,flags),*([ref.guest_allocate,ref.window_client]if slot==25 else[ref.window_client,ref.guest_allocate]),**({'allow_block':adapter.plan.get('expanded_startup') is True}if slot==25 else{}))
                    except ValueError as error:ref.dinput_fault=str(error);finish(9,a);return True
                    row.update(status='implemented',result=result)
                    if slot==25 and result==0:row['output']=hex(words(args[6],1)[0])
                    ret=a+size;put(sp-4,[ret]);ref.cpp_services.append([token,sp-4,ret,*(args+[0]*3)[:3],result,sp+4*arity]);u.reg_write(ids[0],result);u.reg_write(ids[4],sp+4*arity);u.reg_write(X.UC_X86_REG_EIP,ret);return True
                if surface and slot==12:
                    from tools.graphics.d3d9_cube import surface_method
                    try:result=surface_method(ref.dinput,args,token,lambda address,n:bytes(u.mem_read(address,n)),lambda address,data:u.mem_write(address,data),lambda address,n,flags:P.accessible(p['regions'],address,n,flags))
                    except ValueError as error:ref.dinput_fault=str(error);finish(9,a);return True
                    row.update(status='implemented',result=result);ret=a+size;put(sp-4,[ret]);ref.cpp_services.append([token,sp-4,ret,*(args+[0]*3)[:3],result,sp+4*arity]);u.reg_write(ids[0],result);u.reg_write(ids[4],sp+4*arity);u.reg_write(X.UC_X86_REG_EIP,ret);return True
                if adapter.d3d9_managed_textures and texture and slot in(13,17,19,20):
                    from tools.graphics.d3d9_texture import managed_method
                    try:result=managed_method(ref.dinput,args,token,lambda address,n:bytes(u.mem_read(address,n)),lambda address,data:u.mem_write(address,data),lambda address,n,flags:P.accessible(p['regions'],address,n,flags),ref.window_client)
                    except ValueError as error:ref.dinput_fault=str(error);finish(9,a);return True
                    row.update(status='implemented',result=result)
                    ret=a+size;put(sp-4,[ret]);ref.cpp_services.append([token,sp-4,ret,*(args+[0]*3)[:3],result,sp+4*arity]);u.reg_write(ids[0],result);u.reg_write(ids[4],sp+4*arity);u.reg_write(X.UC_X86_REG_EIP,ret);return True
                if adapter.d3d9_queries and not buffer and not surface and not query and not cube and not texture and slot==118:
                    from tools.graphics.d3d9_query import create as create_query
                    try:result=create_query(ref.dinput,args,token,lambda address,n:bytes(u.mem_read(address,n)),lambda address,data:u.mem_write(address,data),lambda address,n,flags:P.accessible(p['regions'],address,n,flags),ref.guest_allocate,ref.window_client)
                    except ValueError as error:ref.dinput_fault=str(error);finish(9,a);return True
                    row.update(status='implemented',result=result)
                    if args[2] and result==0:row['output']=hex(words(args[2],1)[0])
                    ret=a+size;put(sp-4,[ret]);ref.cpp_services.append([token,sp-4,ret,*(args+[0]*3)[:3],result,sp+4*arity]);u.reg_write(ids[0],result);u.reg_write(ids[4],sp+4*arity);u.reg_write(X.UC_X86_REG_EIP,ret);return True
                if slot<=2:
                    try:result=ref.dinput.iunknown(args,token,lambda address,n:bytes(u.mem_read(address,n)),lambda address,data:u.mem_write(address,data),lambda address,n,flags:P.accessible(p['regions'],address,n,flags))
                    except ValueError as error:ref.dinput_fault=str(error);finish(9,a);return True
                    row.update(status='implemented',result=result);ret=a+size;put(sp-4,[ret]);ref.cpp_services.append([token,sp-4,ret,*(args+[0]*3)[:3],result,sp+4*arity]);u.reg_write(ids[0],result);u.reg_write(ids[4],sp+4*arity);u.reg_write(X.UC_X86_REG_EIP,ret);return True
                ref.com_blocker=dict(category='unsupported_com_method',name=kind+'.'+meta['name'],site=hex(a),address=hex(a),return_address=hex(a+size),target=hex(token),arguments=row['arguments'],slot=slot,issued_interface=True,reason='Reached device method not implemented; no draw/resource effects')
                finish(9,a);return True
            if token&0xffff0000==0xfd170000 and token&3==0 and slot in METHODS:
                name,arity=METHODS[slot];sp=u.reg_read(ids[4])
                if adapter.d3d9_device and slot==16 and not P.accessible(p['regions'],sp-4,4+4*arity,3):ref.dinput_fault='Invalid CreateDevice stack';finish(9,a);return True
                args=words(sp,arity)
                try:ref.dinput.validate(args[0],'IDirect3D9',slot,token,lambda address,n:bytes(u.mem_read(address,n)))
                except ValueError as error:ref.dinput_fault=str(error);finish(9,a);return True
                if adapter.d3d9_caps:
                    if not hasattr(ref,'d3d9_calls'):ref.d3d9_calls=[]
                    ref.d3d9_calls.append(dict(name='IDirect3D9.'+name,site=hex(a),return_address=hex(a+size),token=hex(token),arguments=[hex(v)for v in args]))
                if adapter.d3d9_device and a==0x67bd50 and slot==16:
                    from tools.graphics.d3d9_device import create
                    pp_before=words(args[5],14)if P.accessible(p['regions'],args[5],56,3)else None
                    try:result=create(ref.dinput,args,token,lambda address,n:bytes(u.mem_read(address,n)),lambda address,data:u.mem_write(address,data),lambda address,n,flags:P.accessible(p['regions'],address,n,flags),ref.guest_allocate,ref.window_client,__import__('tools.graphics.d3d9_caps',fromlist=['caps_bytes']).caps_bytes(True,adapter.d3d9_shader_profile))
                    except ValueError as error:ref.dinput_fault=str(error);finish(9,a);return True
                    ref.device_creation=dict(site=hex(a),return_address=hex(a+size),arguments=[hex(x)for x in args],hresult=result,output=hex(words(args[6],1)[0]),presentation_before=pp_before,presentation_after=words(args[5],14),hw_tnl_approved=True)
                    ret=a+size;put(sp-4,[ret]);ref.cpp_services.append([token,sp-4,ret,*args[:3],result,sp+28]);u.reg_write(ids[0],result);u.reg_write(ids[4],sp+28);u.reg_write(X.UC_X86_REG_EIP,ret);return True
                if adapter.d3d9_caps and ((a==0x67c916 and slot==6)or(a in(0x67c96b,0x67ca41,0x67cb0c)and slot==7)):
                    if args[1:3]!=[0,22]or not P.accessible(p['regions'],sp-4,4,3):
                        ref.dinput_fault='Unadmitted virtual display mode';finish(9,a);return True
                    result=1
                    if slot==7:
                        if args[3]!=0 or not P.accessible(p['regions'],args[4],16,3):
                            ref.dinput_fault='Unadmitted virtual mode index/output';finish(9,a);return True
                        from tools.graphics.d3d9_caps import MODE
                        u.mem_write(args[4],struct.pack('<4I',*MODE));result=0
                    ret=a+size;put(sp-4,[ret]);ref.cpp_services.append([token,sp-4,ret,*args[:3],result,sp+4*arity]);u.reg_write(ids[0],result);u.reg_write(ids[4],sp+4*arity);u.reg_write(X.UC_X86_REG_EIP,ret);return True
                if adapter.d3d9_caps and a in(0x67d634,0x67d691)and slot==11:
                    if args[1:4]!=[0,1,21]or args[4]not in(0,1)or args[5]not in(2,3,4)or args[6]or not P.accessible(p['regions'],sp-4,4,3):
                        ref.dinput_fault='Unadmitted multisample check';finish(9,a);return True
                    ret=a+size;put(sp-4,[ret]);result=0x8876086a;ref.cpp_services.append([token,sp-4,ret,*args[:3],result,sp+28]);u.reg_write(ids[0],result);u.reg_write(ids[4],sp+28);u.reg_write(X.UC_X86_REG_EIP,ret);return True
                if adapter.d3d9_caps and a==0x67d435 and slot==14:
                    from tools.graphics.d3d9_caps import caps_bytes
                    if args[1:3]!=[0,1]or not P.accessible(p['regions'],args[3],304,3)or not P.accessible(p['regions'],sp-4,4,3):
                        ref.dinput_fault='Unadmitted caps arguments';finish(9,a);return True
                    u.mem_write(args[3],caps_bytes(adapter.d3d9_device,adapter.d3d9_shader_profile));ref.caps_reads=[]
                    import unicorn
                    base=args[3]
                    def cap_read(uc,access,address,size,value,user):
                        row=dict(site=hex(uc.reg_read(X.UC_X86_REG_EIP)),offset=address-base,size=size)
                        if 0x67d437<=uc.reg_read(X.UC_X86_REG_EIP)<0x67d6d6 and row not in ref.caps_reads:ref.caps_reads.append(row)
                    u.hook_add(unicorn.UC_HOOK_MEM_READ,cap_read,begin=base,end=base+303)
                    ret=a+size;put(sp-4,[ret]);ref.cpp_services.append([token,sp-4,ret,*args[:3],0,sp+16]);u.reg_write(ids[0],0);u.reg_write(ids[4],sp+16);u.reg_write(X.UC_X86_REG_EIP,ret);return True
                if adapter.d3d9_identity and a==0x67d3b0 and slot==5:
                    from tools.graphics.d3d9_contract import identifier
                    try:
                        if not P.accessible(p['regions'],sp-4,4,P.R|P.W):raise ValueError('COM return stack')
                        result=identifier(ref.dinput,args,token,lambda address,n:bytes(u.mem_read(address,n)),lambda address,data:u.mem_write(address,data),lambda address,n,flags:P.accessible(p['regions'],address,n,flags))
                    except ValueError as error:ref.dinput_fault=str(error);finish(9,a);return True
                    ret=a+size;put(sp-4,[ret]);row=[token,sp-4,ret,*args[:3],result,sp+4*arity];ref.cpp_services.append(row);ref.service_owners.append(dict(name='IDirect3D9.GetAdapterIdentifier',phase='application',token=hex(token)));u.reg_write(ids[0],result);u.reg_write(ids[4],row[7]);u.reg_write(X.UC_X86_REG_EIP,ret);return True
                ref.com_blocker=dict(category='unsupported_com_method',name='IDirect3D9.'+name,site=hex(a),address=hex(a),return_address=hex(a+size),target=hex(token),slot=slot,stack_arguments=arity,arguments=[hex(x)for x in args],issued_interface=True,reason='Reached D3D9 method not admitted; adapter policy requires review')
                if adapter.d3d9_caps and slot==16:
                    fields=('BackBufferWidth','BackBufferHeight','BackBufferFormat','BackBufferCount','MultiSampleType','MultiSampleQuality','SwapEffect','hDeviceWindow','Windowed','EnableAutoDepthStencil','AutoDepthStencilFormat','Flags','FullScreen_RefreshRateInHz','PresentationInterval')
                    if P.accessible(p['regions'],args[5],56,3):
                        ref.com_blocker['presentation_parameters']=dict(zip(fields,words(args[5],14)))
                        ref.com_blocker['presentation_bytes']=56
                    else:ref.com_blocker['presentation_error']='Invalid in/out presentation pointer'
                    if P.accessible(p['regions'],args[6],4,3):ref.com_blocker['output_pointer_before']=hex(words(args[6],1)[0])
                    ref.com_blocker['effects_applied']=False
                    ref.com_blocker['hresult']=None
                    ref.com_blocker['reason']='Device creation guarded: D3D9 backend ownership, multithreaded access and resource/device lifecycle not implemented'
                finish(9,a);return True
        if adapter.dxdiag_profile:
            from tools.contracts.dxdiag_contract import CALLS as DX_CALLS,invoke
            if a in DX_CALLS:
                arity,slot,kind,reg,name=DX_CALLS[a];sp=u.reg_read(ids[4]);args=words(sp,arity);ret=a+2;token=u.reg_read(ids[('eax','ecx','edx','ebx','esp','ebp','esi','edi').index(reg)])
                if not hasattr(ref,'ole'):
                    from tools.contracts.ole_contract import Ole
                    ref.ole=Ole()
                try:
                    if not P.accessible(p['regions'],sp-4,4,P.R|P.W):raise ValueError('COM return stack')
                    result=invoke(ref.dinput,a,args,token,lambda address,n:bytes(u.mem_read(address,n)),lambda address,data:u.mem_write(address,data),lambda address,n,flags:P.accessible(p['regions'],address,n,flags),ref.guest_allocate,ref.ole)
                except ValueError as error:ref.dinput_fault=str(error);finish(9,a);return True
                put(sp-4,[ret]);row=[token,sp-4,ret,*(args+[0]*3)[:3],result,sp+4*arity];ref.cpp_services.append(row);ref.service_owners.append(dict(name=name,phase='application',token=hex(token)))
                u.reg_write(ids[0],result);u.reg_write(ids[4],row[7]);u.reg_write(X.UC_X86_REG_EIP,ret);return True
        if a==0x4069c7 and adapter.com_services:
            sp=u.reg_read(ids[4]);args=words(sp,2);token=u.reg_read(ids[1]);params=[]
            try:
                ref.dinput.validate(args[0],'DxDiagProvider',3,token,lambda address,n:bytes(u.mem_read(address,n)))
                if not P.accessible(p['regions'],args[1],16,P.R):raise ValueError('DxDiag initialization parameter pointer')
                params=words(args[1],4)
            except ValueError as error:ref.dinput_fault=str(error)
            ref.com_blocker=dict(category='unsupported_com_method',name='IDxDiagProvider.Initialize',address=hex(a),site=hex(a),return_address=hex(a+2),target=hex(token),stack_arguments=2,arguments=[hex(x)for x in args],parameter_words=params,native_method_implemented=False,reason='Portable DxDiag diagnostic data/version provider is not implemented')
            finish(9,a);return True
        if a not in DINPUT_CALLS and a in getattr(adapter,'com_indirect_sites',{}) and adapter.dinput_services:
            reg,size=adapter.com_indirect_sites[a];token=u.reg_read(ids[reg])
            if token&0xffff0000 in(0xfd100000,0xfd110000,0xfd120000,0xfd130000,0xfd140000,0xfd150000,0xfd160000,0xfd170000)and token&0xffff in(0,4,8):
                slot=(token&0xffff)//4;arity=1 if slot else 3;sp=u.reg_read(ids[4]);ret=a+size
                try:
                    if not hasattr(ref,'dinput')or not P.accessible(p['regions'],sp-4,4+4*arity,P.R|P.W):raise ValueError('IUnknown stack/provenance')
                    args=words(sp,arity);result=ref.dinput.iunknown(args,token,lambda address,n:bytes(u.mem_read(address,n)),lambda address,data:u.mem_write(address,data),lambda address,n,flags:P.accessible(p['regions'],address,n,flags))
                except ValueError as error:ref.dinput_fault=str(error);finish(9,a);return True
                put(sp-4,[ret]);row=[token,sp-4,ret,*(args+[0]*3)[:3],result,sp+4*arity]
                ref.cpp_services.append(row);ref.service_owners.append(dict(name=('IUnknown.QueryInterface','IUnknown.AddRef','IUnknown.Release')[slot],phase='application',token=hex(token)))
                u.reg_write(ids[0],result);u.reg_write(ids[4],row[7]);u.reg_write(X.UC_X86_REG_EIP,ret);return True
        if a in DINPUT_CALLS and adapter.dinput_services:
            arity,slot,kind,reg,name=DINPUT_CALLS[a];sp=u.reg_read(ids[4]);args=words(sp,arity);token=u.reg_read(ids[('eax','ecx','edx','ebx','esp','ebp','esi','edi').index(reg)]);ret=a+2
            try:
                if not hasattr(ref,"dinput")or ref.window_client is None:raise ValueError("missing factory/SDL provenance")
                if not P.accessible(p["regions"],sp-4,4,P.R|P.W):raise ValueError("COM call stack")
                if slot==4:
                    ref.dinput.validate_enum(args,token,lambda address,n:bytes(u.mem_read(address,n)))
                    if ref.window_client.request(4)!=1:raise ValueError("attached controllers require guest enumeration callbacks")
                    result=0
                elif slot==7:
                    result=ref.dinput.acquire(args,token,lambda address,n:bytes(u.mem_read(address,n)),ref.window_client.request(5)-1)
                elif slot==6:
                    result=ref.dinput.set_property(args,token,lambda address,n:bytes(u.mem_read(address,n)),lambda address,n,flags:P.accessible(p["regions"],address,n,flags))
                elif slot==13:
                    if not ref.window_client.request(2):raise ValueError("missing live keyboard window")
                    result=ref.dinput.set_cooperative(args,token,lambda address,n:bytes(u.mem_read(address,n)),ref.window_wire,ref.read(K.TIB+0x24))
                elif slot==11:
                    result=ref.dinput.set_format(args,token,lambda address,n:bytes(u.mem_read(address,n)),lambda address,n,flags:P.accessible(p["regions"],address,n,flags))
                else:
                    if not ref.window_client.request(2):raise ValueError("missing live keyboard provider")
                    result=ref.dinput.create_device(args,token,lambda address,n:bytes(u.mem_read(address,n)),lambda address,data:u.mem_write(address,data),lambda address,n,flags:P.accessible(p["regions"],address,n,flags),ref.guest_allocate)
            except ValueError as error:
                ref.dinput_fault=str(error);finish(9,a);return True
            put(sp-4,[ret]);row=[token,sp-4,ret,*(args+[0]*3)[:3],result,sp+4*arity]
            ref.cpp_services.append(row);ref.service_owners.append(dict(name=name,phase="application",token=hex(token)))
            u.reg_write(ids[0],result);u.reg_write(ids[4],row[7]);u.reg_write(X.UC_X86_REG_EIP,ret)
            return True
        name=imports.get(a)
        if adapter.dxdiag_profile and name in('VariantInit','VariantClear','SysStringLen','WideCharToMultiByte'):
            from tools.contracts.ole_contract import Ole
            if not hasattr(ref,'ole'):ref.ole=Ole()
            sp=u.reg_read(ids[4]);ret=ref.read(sp);argc=8 if name=='WideCharToMultiByte'else 1;args=words(sp+4,argc);row=[a,sp,ret,*(args+[0]*3)[:3],0,0];ref.cpp_services.append(row);ref.service_owners.append(dict(name=name,phase='application',token=hex(a)))
            if a==int(__import__('os').environ.get('PSYCHONAUTS_CPP_STOP_TOKEN','0'),0):finish(8,a);return True
            try:answer=ref.ole.invoke(name,args,lambda address,n:bytes(u.mem_read(address,n)),lambda address,data:u.mem_write(address,data),lambda address,n,flags:P.accessible(p['regions'],address,n,flags),ref.guest_release)
            except ValueError as error:ref.dinput_fault=str(error);finish(8,a);return True
            result=u.reg_read(ids[0])if answer is None else answer;row[6:8]=[result,sp+4+argc*4];u.reg_write(ids[0],result);u.reg_write(ids[4],row[7]);u.reg_write(X.UC_X86_REG_EIP,ret);return True
        if name=="CoCreateInstance" and adapter.com_services:
            from tools.contracts.com_contract import activate
            sp=u.reg_read(ids[4]);ret=ref.read(sp);args=words(sp+4,5);row=[a,sp,ret,*args[:3],0,0];ref.cpp_services.append(row);ref.service_owners.append(dict(name=name,phase='application',token=hex(a)))
            if a==int(__import__('os').environ.get('PSYCHONAUTS_CPP_STOP_TOKEN','0'),0):finish(8,a);return True
            try:
                if not hasattr(ref,'apartments')or not hasattr(ref,'dinput'):raise ValueError('missing guest COM state')
                result=activate(ref.apartments,K.TIB,args,ref.dinput,lambda address,n:bytes(u.mem_read(address,n)),lambda address,data:u.mem_write(address,data),lambda address,n,flags:P.accessible(p['regions'],address,n,flags),ref.guest_allocate)
            except ValueError as error:ref.dinput_fault=str(error);finish(8,a);return True
            row[6:8]=[result,sp+24];u.reg_write(ids[0],result);u.reg_write(ids[4],sp+24);u.reg_write(X.UC_X86_REG_EIP,ret);return True
        if name=="CoUninitialize" and adapter.com_services:
            sp=u.reg_read(ids[4]);ret=ref.read(sp);result=u.reg_read(ids[0]);row=[a,sp,ret,0,0,0,0,0];ref.cpp_services.append(row);ref.service_owners.append(dict(name=name,phase='application',token=hex(a)))
            if a==int(__import__('os').environ.get('PSYCHONAUTS_CPP_STOP_TOKEN','0'),0):finish(8,a);return True
            if not hasattr(ref,'apartments'):finish(8,a);return True
            ref.apartments.uninitialize(K.TIB);row[6:8]=[result,sp+4];u.reg_write(ids[4],sp+4);u.reg_write(X.UC_X86_REG_EIP,ret);return True
        if name=="CoInitialize" and adapter.com_services:
            from tools.contracts.com_contract import Apartments
            sp=u.reg_read(ids[4]);ret=ref.read(sp);arg=ref.read(sp+4)
            row=[a,sp,ret,arg,0,0,0,0];ref.cpp_services.append(row);ref.service_owners.append(dict(name=name,phase="application",token=hex(a)))
            if arg or a==int(__import__('os').environ.get('PSYCHONAUTS_CPP_STOP_TOKEN','0'),0):finish(8,a);return True
            if not hasattr(ref,'apartments'):ref.apartments=Apartments()
            try:result=ref.apartments.initialize(K.TIB,2)
            except ValueError as error:ref.dinput_fault=str(error);finish(8,a);return True
            row[6:8]=[result,sp+8]
            u.reg_write(ids[0],result);u.reg_write(ids[4],sp+8);u.reg_write(X.UC_X86_REG_EIP,ret);return True
        if name=="#2" and adapter.dinput_services and adapter.imports[name]['dll'].lower()=="xinput1_3.dll":
            sp=u.reg_read(ids[4]);ret=ref.read(sp);args=words(sp+4,2)
            row=[a,sp,ret,*args,0,0,0];ref.cpp_services.append(row);ref.service_owners.append(dict(name="XInputGetState",phase="application",token=hex(a)))
            if a==int(__import__("os").environ.get("PSYCHONAUTS_CPP_STOP_TOKEN","0"),0) or args[0]!=0 or not P.accessible(p["regions"],args[1],16,P.R|P.W):finish(8,a);return True
            try:
                if ref.window_client is None or ref.window_client.request(4)!=1:raise ValueError("attached XInput device requires state mapping")
            except ValueError:finish(8,a);return True
            row[6:8]=[1167,sp+12];u.reg_write(ids[0],1167);u.reg_write(ids[4],sp+12);u.reg_write(X.UC_X86_REG_EIP,ret)
            return True
        if name in ("EnterCriticalSection","LeaveCriticalSection") and adapter.d3d9_services:
            sp=u.reg_read(ids[4]);ret=ref.read(sp);arg=ref.read(sp+4);row=[a,sp,ret,arg,0,0,0,0];ref.cpp_services.append(row);ref.service_owners.append(dict(name=name,phase='application',token=hex(a)))
            if a==int(__import__('os').environ.get('PSYCHONAUTS_CPP_STOP_TOKEN','0'),0):finish(8,a);return True
            if arg not in getattr(ref,'critical_sections',set()) or not P.accessible(p['regions'],arg,24,P.R|P.W):finish(8,a);return True
            if not hasattr(ref,'critical_depths'):ref.critical_depths={}
            depth=ref.critical_depths.get(arg,0)
            if (name=='LeaveCriticalSection' and not depth)or(name=='EnterCriticalSection' and depth==0xffffffff):finish(8,a);return True
            # Reached startup has one guest thread; no guest CreateThread/scheduler
            # is admitted. CRITICAL_SECTION bytes are opaque, not host pointers.
            ref.critical_depths[arg]=depth+(1 if name=='EnterCriticalSection' else -1)
            result=u.reg_read(ids[0]);row[6:8]=[result,sp+8];u.reg_write(ids[4],sp+8);u.reg_write(X.UC_X86_REG_EIP,ret);return True
        if name == "D3DXMatrixPerspectiveFovRH" and adapter.d3dx_projection_services:
            from tools.graphics.d3dx_projection import reference
            sp = u.reg_read(ids[4])
            ret, dest, *arguments = words(sp, 6)
            row = [a, sp, ret, dest, arguments[0], arguments[1], 0, 0]
            ref.cpp_services.append(row)
            ref.service_owners.append(dict(name=name, phase="application", token=hex(a)))
            requested_stop = int(__import__("os").environ.get("PSYCHONAUTS_CPP_STOP_TOKEN", "0"), 0)
            if (a == requested_stop or ret != 0x692525 or dest != sp + 40
                    or not K.STACK <= dest <= K.STACK + K.STACK_SIZE - 64
                    or not P.accessible(p["regions"], dest, 64, P.R | P.W)):
                finish(8, a)
                return True
            try:
                matrix = reference(arguments, u.reg_read(X.UC_X86_REG_FPCW))
            except ValueError:
                finish(8, a)
                return True
            put(dest, matrix)
            row[6:8] = [dest, sp + 24]
            u.reg_write(ids[0], dest)
            u.reg_write(ids[4], sp + 24)
            u.reg_write(X.UC_X86_REG_EIP, ret)
            return True
        if name == "D3DXMatrixInverse" and adapter.d3dx_inverse_services:
            from tools.graphics.d3dx_inverse import reference
            sp = u.reg_read(ids[4])
            ret, dest, determinant, source = words(sp, 4)
            row = [a, sp, ret, dest, determinant, source, 0, 0]
            ref.cpp_services.append(row)
            ref.service_owners.append(dict(name=name, phase="application", token=hex(a)))
            requested_stop = int(__import__("os").environ.get("PSYCHONAUTS_CPP_STOP_TOKEN", "0"), 0)
            if (a == requested_stop or ret != 0x692793 or dest != sp + 32
                    or determinant != sp + 28 or determinant < K.STACK
                    or dest > K.STACK + K.STACK_SIZE - 64
                    or not P.accessible(p["regions"], determinant, 68, P.R | P.W)
                    or not P.accessible(p["regions"], source, 64, P.R)
                    or max(sp, source) < min(dest + 64, source + 64)):
                finish(8, a)
                return True
            try:
                matrix, det, status = reference(words(source, 16), u.reg_read(X.UC_X86_REG_FPCW),
                                                u.reg_read(X.UC_X86_REG_MXCSR))
            except ValueError:
                finish(8, a)
                return True
            put(dest, matrix)
            put(determinant, [det])
            u.reg_write(X.UC_X86_REG_MXCSR, status)
            row[6:8] = [dest, sp + 16]
            u.reg_write(ids[0], dest)
            u.reg_write(ids[4], sp + 16)
            u.reg_write(X.UC_X86_REG_EIP, ret)
            return True
        if name == "D3DXVec4Transform" and adapter.d3dx_vector_services:
            from tools.graphics.d3dx_vector import reference
            sp = u.reg_read(ids[4])
            ret, dest, source, matrix = words(sp, 4)
            row = [a, sp, ret, dest, source, matrix, 0, 0]
            ref.cpp_services.append(row)
            ref.service_owners.append(dict(name=name, phase="application", token=hex(a)))
            requested_stop = int(__import__("os").environ.get("PSYCHONAUTS_CPP_STOP_TOKEN", "0"), 0)
            if (a == requested_stop or not P.accessible(p["regions"], dest, 16, P.R | P.W)
                    or not P.accessible(p["regions"], source, 16, P.R)
                    or not P.accessible(p["regions"], matrix, 64, P.R)):
                finish(8, a)
                return True
            try:
                output = reference(words(source, 4), words(matrix, 16), u.reg_read(X.UC_X86_REG_FPCW),
                                   u.reg_read(X.UC_X86_REG_MXCSR))
            except ValueError:
                finish(8, a)
                return True
            put(dest, list(output))
            row[6:8] = [dest, sp + 16]
            u.reg_write(ids[0], dest)
            u.reg_write(ids[4], sp + 16)
            u.reg_write(X.UC_X86_REG_EIP, ret)
            return True
        if name == "D3DXGetShaderConstantTable" and adapter.plan.get("expanded_startup") is True:
            sp = u.reg_read(ids[4])
            ret, function, out = words(sp, 3)
            row = [a, sp, ret, function, out, 0, 0, 0]
            ref.cpp_services.append(row)
            ref.service_owners.append(dict(name=name, phase="application", token=hex(a)))
            if a == int(__import__("os").environ.get("PSYCHONAUTS_CPP_STOP_TOKEN", "0"), 0):
                finish(8, a)
                return True
            from tools.graphics.d3dx_constant_table import create as create_constant_table
            try:
                result = create_constant_table(ref.dinput, [function, out], lambda address, n: bytes(u.mem_read(address, n)),
                                               lambda address, data: u.mem_write(address, data),
                                               lambda address, n, flags: P.accessible(p["regions"], address, n, flags),
                                               ref.guest_allocate)
            except ValueError:
                finish(8, a)
                return True
            row[6:8] = [result, sp + 12]
            u.reg_write(ids[0], result)
            u.reg_write(ids[4], sp + 12)
            u.reg_write(X.UC_X86_REG_EIP, ret)
            return True
        if name == "D3DXCreateBuffer" and adapter.plan.get("expanded_startup") is True:
            sp = u.reg_read(ids[4])
            ret, size, out = words(sp, 3)
            row = [a, sp, ret, size, out, 0, 0, 0]
            ref.cpp_services.append(row)
            ref.service_owners.append(dict(name=name, phase="application", token=hex(a)))
            if a == int(__import__("os").environ.get("PSYCHONAUTS_CPP_STOP_TOKEN", "0"), 0):
                finish(8, a)
                return True
            from tools.graphics.d3dx_buffer import create as create_d3dx_buffer
            try:
                result = create_d3dx_buffer(ref.dinput, [size, out], lambda address, data: u.mem_write(address, data),
                                            lambda address, n, flags: P.accessible(p["regions"], address, n, flags),
                                            ref.guest_allocate)
            except ValueError:
                finish(8, a)
                return True
            row[6:8] = [result, sp + 12]
            u.reg_write(ids[0], result)
            u.reg_write(ids[4], sp + 12)
            u.reg_write(X.UC_X86_REG_EIP, ret)
            return True
        if name == "D3DXMatrixRotationQuaternion" and adapter.d3dx_rotation_services:
            sp = u.reg_read(ids[4])
            ret, dest, source = words(sp, 3)
            row = [a, sp, ret, dest, source, 0, 0, 0]
            ref.cpp_services.append(row)
            ref.service_owners.append(dict(name=name, phase="application", token=hex(a)))
            requested_stop = int(__import__("os").environ.get("PSYCHONAUTS_CPP_STOP_TOKEN", "0"), 0)
            if (a == requested_stop
                    or not P.accessible(p["regions"], dest, 64, P.R | P.W)
                    or not P.accessible(p["regions"], source, 16, P.R)
                    or max(dest, source) < min(dest + 64, source + 16)):
                finish(8, a)
                return True
            from tools.graphics.d3dx_rotation import reference as rotation_reference
            try:
                matrix = list(rotation_reference(words(source, 4), u.reg_read(X.UC_X86_REG_FPCW)))
            except ValueError:
                finish(8, a)
                return True
            put(dest, matrix)
            row[6:8] = [dest, sp + 12]
            u.reg_write(ids[0], dest)
            u.reg_write(ids[4], sp + 12)
            u.reg_write(X.UC_X86_REG_EIP, ret)
            return True
        if name=='D3DXFilterTexture'and adapter.d3dx_filter_services:
            sp=u.reg_read(ids[4]);ret=ref.read(sp);args=words(sp+4,4);row=[a,sp,ret,*args[:3],0,0];ref.cpp_services.append(row);ref.service_owners.append(dict(name=name,phase='application',token=hex(a)))
            if a==int(__import__('os').environ.get('PSYCHONAUTS_CPP_STOP_TOKEN','0'),0):finish(8,a);return True
            from tools.graphics.d3dx_box import invoke
            try:result=invoke(ref.dinput,args,lambda address,n:bytes(u.mem_read(address,n)),lambda address,data:u.mem_write(address,data),lambda address,n,flags:P.accessible(p['regions'],address,n,flags),ref.window_client)
            except ValueError as error:ref.dinput_fault=str(error);finish(8,a);return True
            row[6:8]=[result,sp+20];u.reg_write(ids[0],result);u.reg_write(ids[4],sp+20);u.reg_write(X.UC_X86_REG_EIP,ret);return True
        if name=="InitializeCriticalSection" and adapter.d3d9_services:
            sp=u.reg_read(ids[4]);ret=ref.read(sp);arg=ref.read(sp+4);row=[a,sp,ret,arg,0,0,0,0];ref.cpp_services.append(row);ref.service_owners.append(dict(name=name,phase='application',token=hex(a)))
            if a==int(__import__('os').environ.get('PSYCHONAUTS_CPP_STOP_TOKEN','0'),0):finish(8,a);return True
            if not hasattr(ref,'critical_sections'):ref.critical_sections=set()
            if arg in ref.critical_sections or len(ref.critical_sections)==16 or not P.accessible(p['regions'],arg,24,P.R|P.W):finish(8,a);return True
            # Portable recursive mutex uses no spinning; Windows tuning flags are not copied.
            put(arg,[0xffffffff,0xffffffff,0,0,0,0]);ref.critical_sections.add(arg);result=u.reg_read(ids[0]);row[6:8]=[result,sp+8];u.reg_write(ids[4],sp+8);u.reg_write(X.UC_X86_REG_EIP,ret);return True
        if name=="Direct3DCreate9" and adapter.d3d9_services:
            from tools.graphics.d3d9_contract import factory
            sp=u.reg_read(ids[4]);ret=ref.read(sp);arg=ref.read(sp+4);row=[a,sp,ret,arg,0,0,0,0];ref.cpp_services.append(row);ref.service_owners.append(dict(name=name,phase='application',token=hex(a)))
            if a==int(__import__('os').environ.get('PSYCHONAUTS_CPP_STOP_TOKEN','0'),0):finish(8,a);return True
            try:result=factory(ref.dinput,arg,lambda address,data:u.mem_write(address,data),ref.guest_allocate)
            except ValueError as error:ref.dinput_fault=str(error);finish(8,a);return True
            row[6:8]=[result,sp+8];u.reg_write(ids[0],result);u.reg_write(ids[4],sp+8);u.reg_write(X.UC_X86_REG_EIP,ret);return True
        if name=="DirectInput8Create" and adapter.dinput_services:
            from tools.contracts.dinput_contract import Factory
            sp=u.reg_read(ids[4]);ret=ref.read(sp);args=words(sp+4,5)
            row=[a,sp,ret,*args[:3],0,0];ref.cpp_services.append(row)
            ref.service_owners.append(dict(name=name,phase="application",token=hex(a)))
            if a==int(__import__("os").environ.get("PSYCHONAUTS_CPP_STOP_TOKEN","0"),0):finish(8,a);return True
            if not hasattr(ref,"dinput"):ref.dinput=Factory(4096 if adapter.plan.get("expanded_startup") is True else 64 if adapter.managed_texture_formats else 16)
            try:result=ref.dinput.create(args,lambda address,n:bytes(u.mem_read(address,n)),lambda address,data:u.mem_write(address,data),lambda address,n,flags:P.accessible(p["regions"],address,n,flags),ref.guest_allocate)
            except ValueError:finish(8,a);return True
            row[6:8]=[result,sp+24];u.reg_write(ids[0],result);u.reg_write(ids[4],sp+24);u.reg_write(X.UC_X86_REG_EIP,ret)
            return True
        if name=="GetKeyboardLayout" and adapter.guest_keyboard_layout is not None:
            sp=u.reg_read(ids[4]);ret=ref.read(sp);arg=ref.read(sp+4);row=[a,sp,ret,arg,0,0,0,0];ref.cpp_services.append(row);ref.service_owners.append(dict(name=name,phase="application",token=hex(a)))
            if arg or a==int(__import__("os").environ.get("PSYCHONAUTS_CPP_STOP_TOKEN","0"),0):finish(8,a);return True
            row[6:8]=[adapter.guest_keyboard_layout,sp+8];u.reg_write(ids[0],row[6]);u.reg_write(ids[4],row[7]);u.reg_write(X.UC_X86_REG_EIP,ret)
            return True
        if name=="GetFileAttributesA" and adapter.path_services:
            from tools.contracts.directory_contract import normalize
            from tools.contracts.userdata_contract import resolve
            sp=u.reg_read(ids[4]);ret=ref.read(sp);arg=ref.read(sp+4);row=[a,sp,ret,arg,0,0,0,0];ref.cpp_services.append(row);ref.service_owners.append(dict(name=name,phase="application",token=hex(a)))
            if a==int(__import__("os").environ.get("PSYCHONAUTS_CPP_STOP_TOKEN","0"),0):finish(8,a);return True
            try:
                raw=text(arg);canonical=normalize(raw)
                if '/'not in canonical and resolve(raw)[1]:result,error=0x20,None
                else:result,error=ref.searches.attributes(raw)
            except (ValueError,OSError):finish(8,a);return True
            if error is not None:put(K.TIB+0x34,[error])
            row[6:8]=[result,sp+8];u.reg_write(ids[0],result);u.reg_write(ids[4],row[7]);u.reg_write(X.UC_X86_REG_EIP,ret)
            return True
        if name=="_mbctoupper" and adapter.dxdiag_profile:
            sp=u.reg_read(ids[4]);ret=ref.read(sp);arg=ref.read(sp+4);row=[a,sp,ret,arg,0,0,0,0];ref.cpp_services.append(row);ref.service_owners.append(dict(name=name,phase='application',token=hex(a)))
            if arg>127 or a==int(__import__('os').environ.get('PSYCHONAUTS_CPP_STOP_TOKEN','0'),0):finish(8,a);return True
            result=arg-32 if 97<=arg<=122 else arg;row[6:8]=[result,sp+4];u.reg_write(ids[0],result);u.reg_write(ids[4],sp+4);u.reg_write(X.UC_X86_REG_EIP,ret);return True
        if name=="tolower" and adapter.path_services:
            from tools.contracts.path_contract import tolower
            sp=u.reg_read(ids[4]);ret=ref.read(sp);arg=ref.read(sp+4);row=[a,sp,ret,arg,0,0,0,0];ref.cpp_services.append(row);ref.service_owners.append(dict(name=name,phase="application",token=hex(a)))
            if a==int(__import__("os").environ.get("PSYCHONAUTS_CPP_STOP_TOKEN","0"),0):finish(8,a);return True
            try:result=tolower(arg)
            except ValueError:finish(8,a);return True
            row[6:8]=[result,sp+4];u.reg_write(ids[0],result);u.reg_write(ids[4],row[7]);u.reg_write(X.UC_X86_REG_EIP,ret)
            return True
        if name=="_splitpath" and adapter.path_services:
            from tools.contracts.path_contract import invoke
            sp=u.reg_read(ids[4]);ret=ref.read(sp);args=words(sp+4,5)
            row=[a,sp,ret,*args[:3],0,0];ref.cpp_services.append(row);ref.service_owners.append(dict(name=name,phase="application",token=hex(a)))
            if a==int(__import__("os").environ.get("PSYCHONAUTS_CPP_STOP_TOKEN","0"),0):finish(8,a);return True
            try:result=invoke(args,lambda a:text(a),lambda a,b:u.mem_write(a,b),lambda a,n:P.accessible(p["regions"],a,n,P.R|P.W))
            except ValueError:finish(8,a);return True
            row[6:8]=[result,sp+4];u.reg_write(ids[0],result);u.reg_write(ids[4],row[7]);u.reg_write(X.UC_X86_REG_EIP,ret)
            return True
        if name=="GetUserDefaultUILanguage" and adapter.guest_ui_language is not None:
            sp=u.reg_read(ids[4]);ret=ref.read(sp);row=[a,sp,ret,0,0,0,0,0];ref.cpp_services.append(row)
            ref.service_owners.append(dict(name=name,phase="application",token=hex(a)))
            if a==int(__import__("os").environ.get("PSYCHONAUTS_CPP_STOP_TOKEN","0"),0):finish(8,a);return True
            row[6:8]=[adapter.guest_ui_language,sp+4];u.reg_write(ids[0],row[6]);u.reg_write(ids[4],row[7]);u.reg_write(X.UC_X86_REG_EIP,ret)
            return True
        if adapter.tls_services:
            from tools.contracts.tls_contract import ARITIES
            if name in ARITIES:
                arity=ARITIES[name];sp=u.reg_read(ids[4]);ret=ref.read(sp);args=words(sp+4,arity)
                row=[a,sp,ret,*(args+[0]*3)[:3],0,0];ref.cpp_services.append(row)
                ref.service_owners.append(dict(name=name,phase="application",token=hex(a)))
                if a==int(__import__("os").environ.get("PSYCHONAUTS_CPP_STOP_TOKEN","0"),0):finish(8,a);return True
                result,error=ref.tls.invoke(name,args,K.TIB)
                if error is not None:put(K.TIB+0x34,[error])
                row[6:8]=[result,sp+4+4*arity];u.reg_write(ids[0],result);u.reg_write(ids[4],row[7]);u.reg_write(X.UC_X86_REG_EIP,ret)
                return True
        if name=="fopen" and adapter.crt_config_services:
            from tools.contracts.crt_config_contract import ConfigStreams
            sp=u.reg_read(ids[4]);ret=ref.read(sp);args=words(sp+4,2);row=[a,sp,ret,*args,0,0,0];ref.cpp_services.append(row);ref.service_owners.append(dict(name=name,phase='application',token=hex(a)))
            if a==int(__import__('os').environ.get('PSYCHONAUTS_CPP_STOP_TOKEN','0'),0):finish(8,a);return True
            try:
                if not hasattr(ref,'crt_streams'):ref.crt_streams=ConfigStreams(K.TIB)
                result=ref.crt_streams.open(K.TIB,text(args[0]),text(args[1],8))
            except (ValueError,OSError)as error:ref.dinput_fault=str(error);finish(8,a);return True
            put(K.TIB+0x34,[2]);row[6:8]=[result,sp+4];u.reg_write(ids[0],result);u.reg_write(ids[4],sp+4);u.reg_write(X.UC_X86_REG_EIP,ret);return True
        if adapter.userdata_services:
            from tools.contracts.userdata_contract import ARITIES,invoke,resolve
            arity=ARITIES.get(name)
            if name=="CreateFileA":
                peek=words(u.reg_read(ids[4])+4,7)
                if peek[1]&0x40000000 or b":"in text(peek[0]) or b"\\"not in text(peek[0]):
                    try:
                        if peek[1]&0x40000000 or b":"in text(peek[0]) or resolve(text(peek[0]))[1]:arity=7
                    except (ValueError,OSError):arity=7
            if name=="ReadFile":
                h=ref.read(u.reg_read(ids[4])+4);idx=(h-0x0f080100)//16
                if h>=0x0f080100 and(h-0x0f080100)%16==0 and idx<len(ref.file_handles)and ref.file_handles[idx].get("userdata"):arity=5
            if arity is not None:
                sp=u.reg_read(ids[4]);ret=ref.read(sp);args=words(sp+4,arity);row=[a,sp,ret,*(args+[0]*3)[:3],0,0];ref.cpp_services.append(row)
                ref.service_owners.append(dict(name=name,phase="application",token=hex(a)))
                if a==int(__import__("os").environ.get("PSYCHONAUTS_CPP_STOP_TOKEN","0"),0):finish(8,a);return True
                try:
                    if name=="CloseHandle"and not(0x0f080100<=args[0]<0x0f080180 and(args[0]-0x0f080100)%16==0):raise ValueError("unreviewed non-file handle family")
                    ref.userdata_write=lambda address,raw:u.mem_write(address,raw)
                    slot=(args[0]-0x0f080100)//16 if name=="CloseHandle" else -1
                    readonly=ref.file_handles[slot] if 0<=slot<len(ref.file_handles) and ref.file_handles[slot]["file"] and not ref.file_handles[slot].get("userdata") else None
                    if readonly is not None:
                        readonly["file"].close();readonly["file"]=None;readonly["words"][0]=0;ref.file_totals[2]+=1;result,error=1,None
                    else:
                        result,error=invoke(ref,name,args,text,lambda address,n:bytes(u.mem_read(address,n)),put,lambda address,n,flags=3:P.accessible(p["regions"],address,n,flags))
                    if error is not None:put(K.TIB+0x34,[error])
                    row[6:8]=[result,sp+4+4*arity];u.reg_write(ids[0],result);u.reg_write(ids[4],row[7]);u.reg_write(X.UC_X86_REG_EIP,ret)
                except (ValueError,OSError):finish(8,a)
                return True
        if name not in ("CreateWindowExA","DefWindowProcA","getenv","_strnicmp","memcpy","GetVersionExA","CreateFileA","ReadFile","SetFilePointer","GetFileTime","memmove"):return False
        sp=u.reg_read(ids[4]);ret=ref.read(sp);args=words(sp+4,4 if name in("SetFilePointer","GetFileTime")else 5 if name=="ReadFile"else 7 if name=="CreateFileA"else 12 if name=="CreateWindowExA"else 1 if name in("getenv","GetVersionExA")else 3 if name in("_strnicmp","memcpy","memmove")else 4)
        row=[a,sp,ret,*(args+[0]*3)[:3],0,0];ref.cpp_services.append(row)
        ref.service_owners.append(dict(name=name,phase="application",token=hex(a)))
        if a==int(__import__("os").environ.get("PSYCHONAUTS_CPP_STOP_TOKEN","0"),0):finish(8,a);return True
        try:
            if name=="SetFilePointer":
                handle,low,high,origin=args
                index=(handle-0x0f080100)//16
                item=ref.file_handles[index]if handle>=0x0f080100 and(handle-0x0f080100)%16==0 and 0<=index<len(ref.file_handles)else None
                if item is None or not item["file"]:
                    finish(8,a);return True
                elif origin>2:finish(8,a);return True
                elif high and not P.accessible(p["regions"],high,4,P.R|P.W):
                    ref.fault("seekfile_high_pointer");return True
                else:
                    offset=low+(ref.read(high)<<32)if high else low
                    bits=64 if high else 32
                    if offset&(1<<(bits-1)):offset-=1<<bits
                    file=item["file"];old=file.tell()
                    base=(0,old,item["words"][4]+(item["words"][5]<<32))[origin]
                    position=base+offset
                    if position<0:put(K.TIB+0x34,[131]);result=0xffffffff
                    elif position>=1<<63:finish(8,a);return True
                    else:
                        file.seek(offset,origin);position=file.tell()
                        if high:put(high,[position>>32])
                        item["words"][2:4]=[position&0xffffffff,position>>32]
                        ref.file_totals[6]+=1;result=position&0xffffffff
                        ref.file_events.append(dict(operation="seek",name=Path(item["path"]).name,origin=origin,offset=offset,position=position))
                row[6:8]=[result,sp+20];u.reg_write(ids[0],result);u.reg_write(ids[4],sp+20);u.reg_write(X.UC_X86_REG_EIP,ret)
                return True
            if name=="GetFileTime":
                from tools.contracts.guest_file_time import filetime
                import os
                handle,creation,accessed,written=args;index=(handle-0x0f080100)//16
                item=ref.file_handles[index]if handle>=0x0f080100 and(handle-0x0f080100)%16==0 and 0<=index<len(ref.file_handles)else None
                if item is None or not item["file"] or item.get("userdata") or creation or accessed or not written or not P.accessible(p["regions"],written,8,P.R|P.W):
                    finish(8,a);return True
                try:low,high=filetime(os.fstat(item["file"].fileno()).st_mtime_ns)
                except (ValueError,OSError):finish(8,a);return True
                put(written,[low,high]);row[6:8]=[1,sp+20];u.reg_write(ids[0],1);u.reg_write(ids[4],sp+20);u.reg_write(X.UC_X86_REG_EIP,ret)
                return True
            if name=="ReadFile":
                handle,dst,count,returned,overlap=args
                index=(handle-0x0f080100)//16
                item=ref.file_handles[index]if handle>=0x0f080100 and(handle-0x0f080100)%16==0 and 0<=index<len(ref.file_handles)else None
                if item is None or not item["file"]:
                    finish(8,a);return True
                elif overlap or item["words"][7]!=0x80:finish(8,a);return True
                elif count>8*1024*1024 or not returned or not P.accessible(p["regions"],returned,4,P.R|P.W)or(count and not P.accessible(p["regions"],dst,count,P.R|P.W)):
                    ref.fault("readfile_pointer");return True
                else:
                    file=item["file"];position=file.tell();raw=file.read(count)
                    if raw:u.mem_write(dst,raw)
                    put(returned,[len(raw)]);position_after=file.tell();item["words"][2:4]=[position_after&0xffffffff,position_after>>32]
                    total=ref.file_totals[4]+(ref.file_totals[5]<<32)+len(raw)
                    ref.file_totals[4:6]=[total&0xffffffff,total>>32];ref.file_totals[3]+=1
                    ref.file_events.append(dict(operation="read",name=Path(item["path"]).name,offset=position,requested=count,returned=len(raw)))
                    result=1
                row[6:8]=[result,sp+24];u.reg_write(ids[0],result);u.reg_write(ids[4],sp+24);u.reg_write(X.UC_X86_REG_EIP,ret)
                return True
            if name=="CreateFileA":
                import os,errno
                name_bytes=text(args[0])
                parts=name_bytes.decode("latin-1").split("\\")
                if args[1]!=0x80000000 or args[2]>1 or args[3:5]!=[0,3]or args[5]not in(0x80,0x60000001)or args[6]or not name_bytes or any(b in name_bytes for b in b"/:")or any(b<32 or b>=128 for b in name_bytes)or any(not part or part in(".","..")or len(part)>=256 for part in parts):
                    finish(8,a);return True
                directory=Path(os.environ.get("PSYCHONAUTS_GAME_ROOT","game"));matches=[];missing_directory=False
                for depth,part in enumerate(parts):
                    matches=[x for x in directory.iterdir()if x.name.lower()==part.lower()]if directory.is_dir()else []
                    if len(matches)>1:finish(8,a);return True
                    if not matches:missing_directory=depth<len(parts)-1;break
                    directory=matches[0]
                index=next((i for i,x in enumerate(ref.file_handles)if x["words"][0]==0),len(ref.file_handles))
                result=0xffffffff
                if index==8:finish(8,a);return True
                elif not matches:put(K.TIB+0x34,[3 if missing_directory else 2]);ref.file_totals[1]+=1
                else:
                    try:
                        file=matches[0].open("rb");size=matches[0].stat().st_size
                        if not matches[0].is_file():file.close();finish(8,a);return True
                        if any(x["words"][0] and(not args[2] or not x.get("share",1)) and os.path.samefile(x["path"],matches[0]) for x in ref.file_handles):file.close();finish(8,a);return True
                        result=0x0f080100+16*index
                        item=dict(file=file,share=args[2],path=str(matches[0]),words=[1,result,0,0,size&0xffffffff,size>>32,args[1],args[5]])
                        if index==len(ref.file_handles):ref.file_handles.append(item)
                        else:ref.file_handles[index]=item
                        ref.file_totals[0]+=1
                    except OSError as error:
                        code={errno.ENOENT:2,errno.EACCES:5,errno.EMFILE:4,errno.ENFILE:4}.get(error.errno)
                        if code is None:finish(8,a);return True
                        put(K.TIB+0x34,[code]);ref.file_totals[1]+=1
                ref.file_events.append(dict(operation="open",name=name_bytes.decode("ascii"),success=result!=0xffffffff))
                row[6:8]=[result,sp+32];u.reg_write(ids[0],result);u.reg_write(ids[4],sp+32);u.reg_write(X.UC_X86_REG_EIP,ret)
                return True
            if name=="GetVersionExA":
                address=args[0]
                if not P.accessible(p["regions"],address,4,P.R):ref.fault("version_pointer");return True
                if ref.read(address)!=148:finish(8,a);return True
                if not P.accessible(p["regions"],address,148,P.R|P.W):ref.fault("version_pointer");return True
                put(address+4,[5,1,2600,2]);u.mem_write(address+20,bytes(1))
                row[6:8]=[1,sp+8]
                u.reg_write(ids[0],1);u.reg_write(ids[4],sp+8);u.reg_write(X.UC_X86_REG_EIP,ret)
                return True
            if name in("memcpy","memmove"):
                dst,src,count=args
                if count>0x100000 or not P.accessible(p["regions"],dst,max(1,count),P.R|P.W)or not P.accessible(p["regions"],src,max(1,count),P.R):
                    ref.fault("memcpy_pointer");return True
                if name=="memcpy"and count and max(dst,src)<min(dst+count,src+count):
                    finish(8,a);return True
                if count:u.mem_write(dst,bytes(u.mem_read(src,count)))
                row[6:8]=[dst,sp+4]
                u.reg_write(ids[0],dst);u.reg_write(ids[4],sp+4);u.reg_write(X.UC_X86_REG_EIP,ret)
                return True
            if name=="_strnicmp":
                left,right,count=args
                if count>260 or not P.accessible(p["regions"],left,1,P.R)or not P.accessible(p["regions"],right,1,P.R):
                    finish(8,a);return True
                result=0
                for i in range(count):
                    x,y=u.mem_read(left+i,1)[0],u.mem_read(right+i,1)[0]
                    if x>=128 or y>=128:finish(8,a);return True
                    lx=x+32 if 65<=x<=90 else x;ly=y+32 if 65<=y<=90 else y
                    result=(lx-ly)&0xffffffff
                    if result or not x or not y:break
                row[6:8]=[result,sp+4]
                u.reg_write(ids[0],result);u.reg_write(ids[4],sp+4);u.reg_write(X.UC_X86_REG_EIP,ret)
                return True
            if name=="getenv":
                variable=text(args[0])
                if not variable or b"="in variable or ref.read(0x795de8)!=J.CRT+0x210 or ref.read(J.CRT+0x210):
                    finish(8,a);return True
                row[6:8]=[0,sp+4]
                u.reg_write(ids[0],0);u.reg_write(ids[4],sp+4);u.reg_write(X.UC_X86_REG_EIP,ret)
                return True
            if name=="CreateWindowExA":
                if ref.window_wire[0]or ref.class_wire[:2]!=[1,0xc001]or ref.class_wire[4]!=adapter.plan["window_callback"]["target"]:
                    finish(8,a);return True
                if args[0]!=0 or args[3:8]!=[0xc00000,0,0,640,480]or args[8:]!=[0x0f070100,0,p["base"],0]or ref.desktop is None:
                    finish(8,a);return True
                if text(args[1])!=struct.pack("<64I",*ref.class_wire[16:]).split(b"\0")[0]:
                    finish(8,a);return True
                profile=words(J.CRT+0xd00,15)
                if profile[:5]!=[0x57494e31,8,31,8,8]:finish(8,a);return True
                ref.window_client=Client();ref.window_client.request(1,624,441,text(args[2]))
                ref.window_wire[:8]=[1,0,0,0,0x10001,ref.class_wire[4],ref.read(K.TIB+0x24),0]
                put(J.CRT+0xc00,[args[11],args[10],args[9],args[8],args[7],args[6],args[5],args[4],args[3],args[2],args[1],args[0]|0x100])
                put(J.CRT+0xc40,profile[5:]);put(J.CRT+0xc80,[0,0,640,480])
                ref.window_outer=(row,sp,ret);message();return True
            n=ref.window_wire[3];event=ref.window_wire[8+12*n:20+12*n]
            if not ref.window_pending or args!=[0x10001,event[0],event[1],event[2]]or ref.read(K.TIB+0x24)!=ref.window_wire[6]:
                finish(8,a);return True
            ref.window_client.request(2);result=0
            if args[1]==0x81:result=1
            elif args[1]==0x83:
                if args[2]!=0 or not P.accessible(p["regions"],args[3],16,P.R|P.W):ref.fault("nccalcsize_pointer");return True
                rect=words(args[3],4)
                if rect!=[0,0,640,480]:finish(8,a);return True
                put(args[3],[8,31,632,472])
            elif args[1]not in (0x24,1):finish(8,a);return True
            ref.window_wire[7]+=1;row[6:8]=[result,sp+20]
            u.reg_write(ids[0],result);u.reg_write(ids[4],sp+20);u.reg_write(X.UC_X86_REG_EIP,ret)
        except (ValueError,OSError):
            finish(8,a)
        return True
    ref.window_frontier=frontier
    def snapshot(s):
        result=old_snapshot();result["window_wire"]=list(ref.window_wire)
        result["file_wire"]=list(ref.file_totals)+[v for item in ref.file_handles for v in item["words"]]+[0]*(8*(8-len(ref.file_handles)))
        result["file_events"]=list(ref.file_events)
        if hasattr(ref,"directory_events"):result["directory_events"]=list(ref.directory_events);result["find_handles_live"]=len(ref.searches.handles)
        return result
    ref.snapshot=MethodType(snapshot,ref)
